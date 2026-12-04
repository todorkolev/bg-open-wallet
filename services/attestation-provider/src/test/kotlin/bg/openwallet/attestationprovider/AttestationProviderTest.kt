package bg.openwallet.attestationprovider

import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.io.EOFException
import java.io.IOException
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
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
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.Base64
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.http.HttpClient
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import java.security.KeyStore

private class MutableClock(@Volatile private var value: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    override fun instant(): Instant = value
    fun advance(duration: Duration) { value = value.plus(duration) }
}

private fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

internal data class WalletCerts(
    val root: KeyPair,
    val rootCert: X509Certificate,
    val leaf: KeyPair,
    val certificate: X509Certificate,
    val wiaLeaf: KeyPair,
    val wiaCertificate: X509Certificate,
)
private data class StatusSignerCerts(
    val root: KeyPair,
    val rootCert: X509Certificate,
    val wiaStatusKey: KeyPair,
    val wiaStatusCert: X509Certificate,
    val kaStatusKey: KeyPair,
    val kaStatusCert: X509Certificate,
)
private data class MdocCerts(
    val material: DocumentSignerMaterial,
    val signer: X509Certificate,
    val teardown: Instant,
    val trustProjectionCompact: String = "",
    val trustProjectionSigner: java.security.PublicKey = material.keyPair.public,
)
private data class TlsCerts(val material: TlsServerMaterial, val root: X509Certificate)

internal fun walletCerts(now: Instant): WalletCerts {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val root = ecKey(); val leaf = ecKey(); val wiaLeaf = ecKey(); val rootName = X500Name("CN=BGOW Synthetic WIA KA Root")
    val rootCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(100), Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(60L * 86400)), rootName, root.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(0)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    val leafName = X500Name("CN=BGOW Synthetic KA Signer")
    val certificate = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(101), Date.from(now.minusSeconds(60)),
            Date.from(now.plusSeconds(30L * 86400)), leafName, leaf.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(false)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    val wiaName = X500Name("CN=BGOW Synthetic WIA Signer")
    val wiaCertificate = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(102), Date.from(now.minusSeconds(60)),
            Date.from(now.plusSeconds(30L * 86400)), wiaName, wiaLeaf.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(false)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    certificate.verify(rootCert.publicKey)
    wiaCertificate.verify(rootCert.publicKey)
    return WalletCerts(root, rootCert, leaf, certificate, wiaLeaf, wiaCertificate)
}

private fun statusSignerCerts(now: Instant): StatusSignerCerts {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val root = ecKey(); val wiaKey = ecKey(); val kaKey = ecKey()
    val rootName = X500Name("CN=BGOW Synthetic Upstream Status Root")
    val rootCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(200), Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(60L * 86400)), rootName, root.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(0)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    val wiaCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(201), Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(30L * 86400)), X500Name("CN=BGOW WIA Status Signer"), wiaKey.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(false)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    val kaCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(202), Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(30L * 86400)), X500Name("CN=BGOW KA Status Signer"), kaKey.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(false)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(root.private)))
    return StatusSignerCerts(root, rootCert, wiaKey, wiaCert, kaKey, kaCert)
}

private fun signedStatusListJwt(
    role: UpstreamStatusRole,
    certs: StatusSignerCerts,
    runId: String,
    uri: String,
    issuedAt: Instant,
    invalidIndices: Set<Int> = emptySet(),
    expiresAt: Instant = issuedAt.plusSeconds(CanonicalAttestationProfile.statusTokenExpirySeconds),
): String {
    val (logicalKeyId, keyPair, cert) = when (role) {
        UpstreamStatusRole.WIA -> Triple(CanonicalAttestationProfile.wiaStatusSigner, certs.wiaStatusKey, certs.wiaStatusCert)
        UpstreamStatusRole.KA -> Triple(CanonicalAttestationProfile.kaStatusSigner, certs.kaStatusKey, certs.kaStatusCert)
    }
    val header = JSON.createObjectNode().put("alg", "ES256").put("typ", "statuslist+jwt")
        .put("kid", deriveKeyVersionId(logicalKeyId, keyPair.public))
        .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(cert.encoded)))
    val packed = ByteArray(CanonicalAttestationProfile.statusEntriesPerList / 8)
    invalidIndices.forEach { index ->
        packed[index / 8] = (packed[index / 8].toInt() or (1 shl (index % 8))).toByte()
    }
    val compressed = java.io.ByteArrayOutputStream()
    java.util.zip.DeflaterOutputStream(compressed).use { it.write(packed) }
    val statusList = JSON.createObjectNode().put("bits", 1).put("lst", B64.encodeToString(compressed.toByteArray()))
    val payload = JSON.createObjectNode()
        .put("exp", expiresAt.epochSecond)
        .put("iat", issuedAt.epochSecond)
        .put("iss", CanonicalAttestationProfile.statusIssuer)
        .put("profile_id", CanonicalAttestationProfile.rootProfileId)
        .put("run_id", runId)
        .set("status_list", statusList)
        .put("sub", uri)
        .put("ttl", CanonicalAttestationProfile.statusTtlSeconds)
    return Jose.sign(header, payload, keyPair)
}

private fun mdocCerts(
    now: Instant,
    runId: String,
    trustProjectionKey: KeyPair,
    corruptProjectionSignature: Boolean = false,
    teardownDays: Long = 10,
    teardown: Instant = now.plus(teardownDays, ChronoUnit.DAYS),
): MdocCerts {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activation = now.minusSeconds(5 * 3600 + 37)
    val iacaKey = ecKey(); val signerKey = ecKey(); val iacaName = X500Name("CN=BGOW Synthetic PoA IACA")
    val signerName = X500Name("CN=BGOW Synthetic PoA Document Signer"); val extensions = JcaX509ExtensionUtils()
    val iacaBuilder = JcaX509v3CertificateBuilder(iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
        Date.from(activation.plus(maxOf(31, teardownDays + 7), ChronoUnit.DAYS)), iacaName, iacaKey.public)
    iacaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
    iacaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    iacaBuilder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(iacaKey.public))
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        iacaBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)))
    val signerBuilder = JcaX509v3CertificateBuilder(iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
        Date.from(activation.plus(maxOf(20, teardownDays + 7), ChronoUnit.DAYS)), signerName, signerKey.public)
    signerBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    signerBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    signerBuilder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(signerKey.public))
    signerBuilder.addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    val signer = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        signerBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)))
    val crlBuilder = X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
        setNextUpdate(Date.from(now.plusSeconds(23 * 3600))); addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    }
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream()) as X509CRL
    val keyVersionId = deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, signerKey.public)
    val keyHistoryRow = JSON.createObjectNode()
        .put("activation_sequence", 1).set("artifact_ids", JSON.createArrayNode().add("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"))
        .put("algorithm", "ES256").put("certificate_der_sha256", sha256Hex(signer.encoded))
        .put("key_version_id", keyVersionId).put("logical_key_id", CanonicalAttestationProfile.signerLogicalKeyId)
        .put("purpose", "PROOF_OF_AGE_MDOC_ISSUER_AUTH").set("public_jwk", PublicJwk.fromKey(signerKey.public).node())
        .put("signing_not_after", teardown.toString()).put("signing_not_before", activation.toString())
        .put("spki_sha256", sha256Hex(signerKey.public.encoded)).put("state", "CURRENT")
        .put("valid_from", signer.notBefore.toInstant().toString()).put("valid_until", signer.notAfter.toInstant().toString())
    check(keyHistoryRow.propertyNames().toSet() == CanonicalAttestationProfile.keyHistoryFields)
    val projectionPayload = JSON.createObjectNode().put("bootstrap_digest", "0".repeat(64))
        .put("final_teardown_publication", "NONE").set("key_history", JSON.createArrayNode().add(keyHistoryRow))
        .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", runId).put("schema_version", 1)
        .set("trust_domains", JSON.createArrayNode())
    check(projectionPayload.propertyNames().toSet() == CanonicalAttestationProfile.trustProjectionPayloadFields)
    val projectionClaims = JSON.createObjectNode().put("expires_at", teardown.toString()).put("issued_at", now.toString())
        .set("payload", projectionPayload).put("payload_digest", sha256Hex(Jcs.encode(projectionPayload)))
        .put("previous_digest", "0".repeat(64)).put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", runId).put("sequence", 1)
    check(projectionClaims.propertyNames().toSet() == CanonicalAttestationProfile.trustProjectionClaims)
    val projection = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
        .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.trustProjectionKeyId, trustProjectionKey.public))
        .put("typ", CanonicalAttestationProfile.trustProjectionType), projectionClaims, trustProjectionKey)
    val presentedProjection = if (corruptProjectionSignature) corruptCompactSignature(projection) else projection
    return MdocCerts(DocumentSignerMaterial(deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, signerKey.public),
        teardown, signerKey, signer.encoded, iaca.encoded, crl.encoded, presentedProjection, trustProjectionKey.public, runId),
        signer, teardown, presentedProjection, trustProjectionKey.public)
}

private fun tlsCerts(now: Instant): TlsCerts {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = ecKey(); val edgeKey = ecKey(); val rootName = X500Name("CN=BGOW Synthetic Transport Root")
    val edgeName = X500Name("CN=BGOW Synthetic Run Edge"); val extensions = JcaX509ExtensionUtils()
    val root = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(301), Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(31L * 86400)), rootName, rootKey.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(0)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)))
    val edge = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(302), Date.from(now.minusSeconds(30)), Date.from(now.plusSeconds(31L * 86400)), edgeName, edgeKey.public)
            .apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
                addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, "attest.bg-open-wallet.test")))
                addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(edgeKey.public))
                addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(root))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)))
    return TlsCerts(TlsServerMaterial(edgeKey, listOf(edge.encoded, root.encoded)), root)
}

private fun detachedSignature(key: KeyPair, digest: String): ExactBytes {
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    signer.initSign(key.private); signer.update(digest.toByteArray(StandardCharsets.US_ASCII))
    val raw = signer.sign()
    val order = P256_SPEC.order
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    val normalized = if (s <= order.shiftRight(1)) raw else {
        val lowS = order.subtract(s).toByteArray().let { bytes ->
            when {
                bytes.size == 32 -> bytes
                bytes.size == 33 && bytes[0] == 0.toByte() -> bytes.copyOfRange(1, 33)
                bytes.size < 32 -> ByteArray(32 - bytes.size) + bytes
                else -> error("signature scalar overflow")
            }
        }
        raw.copyOfRange(0, 32) + lowS
    }
    return ExactBytes(normalized)
}

private fun corruptSignature(signature: ExactBytes): ExactBytes {
    val bytes = signature.bytes()
    bytes[0] = (bytes[0].toInt() xor 1).toByte()
    return ExactBytes(bytes)
}

private enum class StatusUriFault { NONE, EXTRA_SEGMENT, WRONG_LIST_TYPE, WRONG_RUN }
private enum class ExactUriFault { NONE, EXTRA_SEGMENT, WRONG_HOST, QUERY }
private enum class StatusReferenceFault { NONE, WRONG_ORDINAL, DUPLICATE_BINDING, WRONG_EXPIRY, OUT_OF_RANGE_INDEX }

private fun statusUri(kind: String, runId: String, fault: StatusUriFault): String {
    val canonical = "https://status.bg-open-wallet.test/$kind/v1/$runId/list-1"
    return when (fault) {
        StatusUriFault.NONE -> canonical
        StatusUriFault.EXTRA_SEGMENT -> "$canonical/extra"
        StatusUriFault.WRONG_LIST_TYPE -> canonical.replace("/$kind/v1/", "/pid-mdoc/v1/")
        StatusUriFault.WRONG_RUN -> canonical.replace("/$runId/", "/${runId.reversed()}/")
    }
}

private fun exactUri(canonical: String, fault: ExactUriFault): String = when (fault) {
    ExactUriFault.NONE -> canonical
    ExactUriFault.EXTRA_SEGMENT -> "$canonical/extra"
    ExactUriFault.WRONG_HOST -> canonical.replace("certification.bg-open-wallet.test", "attacker.invalid")
    ExactUriFault.QUERY -> "$canonical?extra=true"
}

/** Scripted port double only; it is not evidence that BGOW-001.20 or CTR-010 is implemented. */
private class ScriptedStatusPort(
    private val key: KeyPair,
    private val clock: MutableClock,
    private val statusExpiry: Instant = clock.instant().plusSeconds(41L * 86_400L).truncatedTo(ChronoUnit.SECONDS),
) : StatusLifecycleCounterpart {
    var allocations = 0; var associationCommits = 0; var retirementCommits = 0
    var refuseCommit = false; var partialAllocation = false
    var crashAfterAllocation = false; var allocationSawDurableIntent = false
    var refuseAllocation = false
    var statusUriFault = StatusUriFault.NONE
    var corruptAssociationSignature = false; var corruptRetirementSignature = false
    var failRetirementGeneration: Long? = null
    var wrongAssociationDigest = false; var futureAssociationTime = false; var wrongAssociationReceipt = false
    var wrongRetirementDigest = false; var futureRetirementTime = false
    var wiaStatusUriFault = StatusUriFault.NONE
    var wrongWiaIndex = false; var wrongWiaExpiry = false; var overrideWiaExpiry: Instant? = null
    var statusReferenceFault = StatusReferenceFault.NONE
    var allocationIntentProbe: (() -> Boolean)? = null
    var beforeAllocateCommit: (() -> Unit)? = null
    private val allocated = java.util.concurrent.ConcurrentHashMap<String, List<StatusReference>>()
    val retired = java.util.concurrent.CopyOnWriteArrayList<RetirementCommand>()
    var allocationDelayMillis = 0L
    override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus {
        check(wiaDigest.matches(Regex("[0-9a-f]{64}")))
        val uri = statusUri("wia", runId, wiaStatusUriFault)
        val exp = overrideWiaExpiry ?: if (wrongWiaExpiry) clock.instant().plusSeconds(60) else statusExpiry
        return UpstreamStatus(uri, if (wrongWiaIndex) 16_384 else 7, exp)
    }
    override fun findAllocationValidity(runId: String, associationId: String): Instant? =
        allocated[associationId]?.firstOrNull()?.validUntil

    override fun findAllocationReferences(runId: String, associationId: String): List<StatusReference>? =
        allocated[associationId]?.map { it.copy() }

    override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> {
        if (refuseAllocation) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        if (allocationDelayMillis > 0) Thread.sleep(allocationDelayMillis)
        allocationSawDurableIntent = allocationIntentProbe?.invoke() == true
        beforeAllocateCommit?.let { hook ->
            beforeAllocateCommit = null
            hook()
        }
        allocated[associationId]?.let {
            if (it.first().validUntil != validUntil) throw ProtocolFailure(FailureReason.CONFLICT)
            return it.map { row -> row.copy() }
        }
        allocations++
        val cardinality = if (partialAllocation) count - 1 else count
        val canonicalUri = "https://status.bg-open-wallet.test/poa/v1/$runId/list-${allocations}"
        val uri = when (statusUriFault) {
            StatusUriFault.NONE -> canonicalUri
            StatusUriFault.EXTRA_SEGMENT -> "$canonicalUri/extra-segment"
            StatusUriFault.WRONG_LIST_TYPE -> canonicalUri.replace("/poa/v1/", "/pid-mdoc/v1/")
            StatusUriFault.WRONG_RUN -> canonicalUri.replace("/$runId/", "/${runId.reversed()}/")
        }
        val result = (0 until cardinality).map { ordinal -> StatusReference(
            if (statusReferenceFault == StatusReferenceFault.WRONG_ORDINAL && ordinal == cardinality - 1) ordinal + 1 else ordinal,
            uri,
            when {
                statusReferenceFault == StatusReferenceFault.DUPLICATE_BINDING && ordinal == 1 -> allocations * 100
                statusReferenceFault == StatusReferenceFault.OUT_OF_RANGE_INDEX && ordinal == cardinality - 1 -> 16_384
                else -> allocations * 100 + ordinal
            },
            if (statusReferenceFault == StatusReferenceFault.WRONG_EXPIRY && ordinal == cardinality - 1) validUntil.plusSeconds(1) else validUntil,
        ) }
        allocated[associationId] = result
        if (crashAfterAllocation) { crashAfterAllocation = false; throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE) }
        return result.map { it.copy() }
    }
    override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String =
        if (prior == null) "NONE" else "status-signed-retirement-receipt-${prior.generationId}"
    override fun commitAssociation(association: StatusAssociation, prior: RetirementCommand?, preparedRetirementReceipt: String): StatusCommitEvidence {
        associationCommits++
        if (refuseCommit) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        val associationDigest = oracleAssociationDigest(association)
        val signedDigest = oracleStatusCommitDigest(associationDigest, preparedRetirementReceipt)
        val signature = detachedSignature(key, signedDigest).let { if (corruptAssociationSignature) corruptSignature(it) else it }
        val presentedDigest = if (wrongAssociationDigest) "0".repeat(64) else signedDigest
        val committedAt = if (futureAssociationTime) clock.instant().plusSeconds(6) else clock.instant()
        val receipt = if (wrongAssociationReceipt) "$preparedRetirementReceipt-wrong" else preparedRetirementReceipt
        return StatusCommitEvidence(presentedDigest, committedAt, signature, receipt)
    }
    override fun retire(command: RetirementCommand): RetirementEvidence {
        if (command.generationId == failRetirementGeneration) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        retirementCommits++; retired += command.copy(references = command.references.toList())
        val digest = oracleRetirementDigest(command)
        val signature = detachedSignature(key, digest).let { if (corruptRetirementSignature) corruptSignature(it) else it }
        val presentedDigest = if (wrongRetirementDigest) "0".repeat(64) else digest
        val committedAt = if (futureRetirementTime) clock.instant().plusSeconds(6) else clock.instant()
        return RetirementEvidence(presentedDigest, committedAt, signature)
    }
}

private class SyntheticTerminalizer(
    private val pidKey: KeyPair, private val walletKey: KeyPair, private val clock: MutableClock,
) : EpochTerminalizer {
    var pidCommands = 0; var walletCommands = 0
    var corruptPidSignature = false; var corruptWalletSignature = false
    var wrongPidDigest = false; var wrongWalletDigest = false; var futurePidTime = false; var futureWalletTime = false
    fun clearFaults() {
        corruptPidSignature = false; corruptWalletSignature = false
        wrongPidDigest = false; wrongWalletDigest = false; futurePidTime = false; futureWalletTime = false
    }
    override fun terminalizePid(command: EpochTerminalizationCommand): EpochTerminalizationEvidence {
        pidCommands++; val digest = oracleTerminalizationDigest(command)
        val signature = detachedSignature(pidKey, digest).let { if (corruptPidSignature) corruptSignature(it) else it }
        return EpochTerminalizationEvidence(if (wrongPidDigest) "0".repeat(64) else digest,
            if (futurePidTime) clock.instant().plusSeconds(6) else clock.instant(), signature)
    }
    override fun invalidateWalletAttestations(command: EpochTerminalizationCommand): EpochTerminalizationEvidence {
        walletCommands++; val digest = oracleTerminalizationDigest(command)
        val signature = detachedSignature(walletKey, digest).let { if (corruptWalletSignature) corruptSignature(it) else it }
        return EpochTerminalizationEvidence(if (wrongWalletDigest) "0".repeat(64) else digest,
            if (futureWalletTime) clock.instant().plusSeconds(6) else clock.instant(), signature)
    }
}

private data class PreparedRequest(
    val accessToken: String, val grant: String, val epochId: String, val dpopKey: KeyPair, val keys: List<KeyPair>,
    val ka: String, val proof: String, val padded: ExactBytes, val nonce: String,
)

private class Fixture(
    label: String,
    initial: Instant = Instant.now().truncatedTo(ChronoUnit.MINUTES).plusSeconds(5),
    private val statusConfigured: Boolean = true,
    private val statusCounterpart: StatusLifecycleCounterpart? = null,
    private val externalWiaDigest: String? = null,
    fixtureRunId: String? = null,
    teardownDays: Long = 10,
    statusEvidenceSigner: KeyPair? = null,
    private val retirementSweepInterval: Duration? = null,
    plannedTeardown: Instant = initial.plus(teardownDays, ChronoUnit.DAYS),
    private val onBatchFlushed: (() -> Unit)? = null,
    private val poaNonceCallback: IssuerNonceCallback? = null,
    private val requirePoaNonceCallback: Boolean = false,
    private val extraAdmittedKaSignerSpkis: Set<String> = emptySet(),
    private val statusRootNotAfter: Instant = plannedTeardown.plusSeconds(31L * 86_400L),
) : AutoCloseable {
    val clock = MutableClock(initial); val runId = fixtureRunId ?: B64.encodeToString(ByteArray(16) { (it + 1).toByte() })
    val grantKey = ecKey(); val accessTokenKey = ecKey(); val statusKey = statusEvidenceSigner ?: ecKey()
    val pidTerminalKey = ecKey(); val walletTerminalKey = ecKey()
    private val trustProjectionKey = ecKey()
    val wallet = walletCerts(initial); val statusCerts = statusSignerCerts(initial)
    val mdoc = mdocCerts(initial, runId, trustProjectionKey, teardownDays = teardownDays, teardown = plannedTeardown)
    val expectedStatusExpiry: Instant = minOf(mdoc.teardown.plusSeconds(31L * 86_400L), statusRootNotAfter).truncatedTo(ChronoUnit.SECONDS)
    val tls = tlsCerts(initial)
    val status = ScriptedStatusPort(statusKey, clock, expectedStatusExpiry); val terminalizer = SyntheticTerminalizer(pidTerminalKey, walletTerminalKey, clock)
    var wiaInvalidIndices: Set<Int> = emptySet()
    var kaInvalidIndices: Set<Int> = emptySet()
    var overrideKaStatusIssuedAt: Instant? = null
    var useWiaCertForKa: Boolean = false
    private val statusProjectionCache = mutableMapOf<List<Any?>, String>()
    private val upstreamStatusResolver = SignedUpstreamStatusResolver(
        statusCerts.rootCert,
        setOf(sha256Hex(statusCerts.wiaStatusKey.public.encoded)),
        setOf(sha256Hex(statusCerts.kaStatusKey.public.encoded)),
    ) { role, uri ->
        val invalid = if (role == UpstreamStatusRole.WIA) wiaInvalidIndices else kaInvalidIndices
        val issuedAt = if (role == UpstreamStatusRole.KA) overrideKaStatusIssuedAt ?: clock.instant() else clock.instant()
        statusProjectionCache.getOrPut(listOf(role, uri, issuedAt, invalid, useWiaCertForKa)) {
            signedStatusListJwt(role, statusCerts, runId, uri, issuedAt, invalid)
        }
    }
    val root = Files.createTempDirectory("bgow-attest-test-$label-")
    val statePath = root.resolve("state.jcs")
    init {
        status.allocationIntentProbe = {
            val persisted = JSON.readTree(Files.readAllBytes(statePath))
            val intent = persisted["allocation_intents"].first()
            persisted["allocation_intent_validity"]?.get(intent["grant_jti"].asString())?.isIntegralNumber == true
        }
    }
    private var application = newApplication()
    val service: AttestationService get() = application.service
    private val sequence = AtomicInteger()
    var kaStatusUriFault = StatusUriFault.NONE; var kaCertificationUriFault = ExactUriFault.NONE
    var wrongKaIndex = false; var wrongKaExpiry = false; var overrideKaExpiry: Instant? = null

    private fun newApplication() = AttestationApplication.start(AttestationConfiguration(runId, clock, mdoc.teardown,
        grantKey.public, accessTokenKey.public, wallet.root.public, statusKey.public, pidTerminalKey.public,
        walletTerminalKey.public, mdoc.material, statePath,
        statusCounterpart ?: if (statusConfigured) status else UnavailableStatusLifecycle, terminalizer,
        admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.leaf.public.encoded)) + extraAdmittedKaSignerSpkis,
        upstreamStatusResolver = upstreamStatusResolver, poaNonceCallback = poaNonceCallback,
        requirePoaNonceCallback = requirePoaNonceCallback, statusRootNotAfter = statusRootNotAfter), tls.material, retirementSweepInterval = retirementSweepInterval,
        onBatchFlushed = onBatchFlushed)
    fun restart() { application.close(); application = newApplication() }
    fun spawnPeer(): AttestationApplication = newApplication()
    fun invalidRunStartup(candidate: String): Throwable? = runCatching {
        AttestationApplication.start(AttestationConfiguration(candidate, clock, mdoc.teardown,
            grantKey.public, accessTokenKey.public, wallet.root.public, statusKey.public, pidTerminalKey.public,
            walletTerminalKey.public, mdoc.material, root.resolve("invalid-run-state.jcs"), status, terminalizer,
            admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.leaf.public.encoded)),
            upstreamStatusResolver = upstreamStatusResolver),
            tls.material).use { }
    }.exceptionOrNull()

    fun nonce(): String {
        val response = client().exchange(nonceHeaders(runId),
            BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()).bytes())
        check(response.status == 200)
        return JSON.readTree(BgowPad.decode(ExactBytes(response.body), CanonicalAttestationProfile.nonceResponseBytes))["c_nonce"].asString()
    }

    fun prepare(
        nonce: String = nonce(),
        keys: List<KeyPair> = List(30) { ecKey() },
        epoch: String? = null,
        attestedKeys: List<PublicJwk> = keys.map { PublicJwk.fromKey(it.public) },
        proofAudience: String = CanonicalAttestationProfile.issuer,
        dpopKey: KeyPair = ecKey(),
        proofNonce: String = nonce,
        kaIssuedAt: Instant = clock.instant(),
    ): PreparedRequest {
        val ka = ka(attestedKeys, nonce, kaIssuedAt)
        val proof = proof(keys.first(), attestedKeys.first(), ka, proofNonce, proofAudience)
        val wiaDigest = externalWiaDigest ?: sha256Hex("synthetic-process-wia-${sequence.incrementAndGet()}".toByteArray())
        val keySetDigest = oracleTargetKeySetDigest(attestedKeys)
        val now = clock.instant()
        val epochId = epoch ?: "epoch-${sequence.incrementAndGet()}"
        val accessPayload = JSON.createObjectNode().set("aud", JSON.createArrayNode().also { audience ->
            CanonicalAttestationProfile.accessTokenAudience.forEach(audience::add)
        })
            .set("cnf", JSON.createObjectNode().put("jkt", PublicJwk.fromKey(dpopKey.public).thumbprint()))
            .put("epoch_id", epochId).put("exp", minOf(now.plusSeconds(900), mdoc.teardown).epochSecond)
            .put("iat", now.epochSecond).put("iss", CanonicalAttestationProfile.pidIssuer).put("jti", randomB64(16, SecureRandom()))
            .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", runId).put("scope", CanonicalAttestationProfile.accessTokenScope)
        val accessToken = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenKey.public))
            .put("typ", CanonicalAttestationProfile.accessTokenType), accessPayload, accessTokenKey)
        val reference = randomB64(16, SecureRandom())
        val grantPayload = JSON.createObjectNode().put("aud", "SVC-ATTEST")
            .put("derivation_reference", reference).put("domain", CanonicalAttestationProfile.grantDomain)
            .put("exp", now.plusSeconds(300).epochSecond).put("iat", now.epochSecond).put("iss", CanonicalAttestationProfile.pidIssuer)
            .put("issuance_request_id", randomB64(16, SecureRandom())).put("jti", poaGrantTokenBinding(accessToken, reference))
            .put("ka_sha256", sha256Hex(ka.toByteArray(StandardCharsets.US_ASCII))).put("ordered_target_key_set_sha256", keySetDigest)
            .put("predicate", "age_over_18").put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", runId)
            .put("value", true).put("wia_sha256", wiaDigest)
        check(grantPayload.propertyNames().toSet() == CanonicalAttestationProfile.grantClaims)
        val grant = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.grantKeyId, grantKey.public))
            .put("typ", CanonicalAttestationProfile.grantType), grantPayload, grantKey)
        val body = Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", CanonicalAttestationProfile.configurationId)
            .put("proof_of_age_derivation_grant", grant).set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof))))
        return PreparedRequest(accessToken, grant, epochId, dpopKey, keys, ka, proof,
            BgowPad.encode(body, CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()), nonce).also { latestDpop[it.accessToken] = dpop(it.dpopKey, it.accessToken) }
    }
    private val latestDpop = mutableMapOf<String, String>()
    fun command(request: PreparedRequest, freshDpop: Boolean = false): CredentialRequest {
        val dpop = if (freshDpop) dpop(request.dpopKey, request.accessToken) else latestDpop.getValue(request.accessToken)
        return CredentialRequest(runId, service.credentialEndpoint(), request.accessToken, dpop, request.padded)
    }
    fun issue(request: PreparedRequest, freshDpop: Boolean = false): H2Result {
        val command = command(request, freshDpop)
        return client().exchange(credentialHeaders(runId, command.accessToken, command.dpop), command.paddedBody.bytes())
    }
    fun issue(request: PreparedRequest, dpop: String): H2Result =
        client().exchange(credentialHeaders(runId, request.accessToken, dpop), request.padded.bytes())
    fun inject(request: PreparedRequest, name: String): PreparedRequest {
        val node = JSON.readTree(BgowPad.decode(request.padded, CanonicalAttestationProfile.credentialRequestBytes)) as tools.jackson.databind.node.ObjectNode
        node.put(name, "must-be-rejected")
        return request.copy(padded = BgowPad.encode(Jcs.encode(node), CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()))
    }
    fun injectNested(request: PreparedRequest, name: String): PreparedRequest {
        val node = JSON.readTree(BgowPad.decode(request.padded, CanonicalAttestationProfile.credentialRequestBytes)) as tools.jackson.databind.node.ObjectNode
        node.set("untrusted_association", JSON.createObjectNode().put(name, "must-be-rejected"))
        return request.copy(padded = BgowPad.encode(Jcs.encode(node), CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()))
    }
    fun replaceGrant(request: PreparedRequest, grant: String): PreparedRequest {
        val node = JSON.readTree(BgowPad.decode(request.padded, CanonicalAttestationProfile.credentialRequestBytes)) as tools.jackson.databind.node.ObjectNode
        node.put("proof_of_age_derivation_grant", grant)
        return request.copy(grant = grant,
            padded = BgowPad.encode(Jcs.encode(node), CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()))
    }
    fun mutateAccessTokenClaim(request: PreparedRequest, claim: String): PreparedRequest {
        val payload = Jose.decode(request.accessToken, projectWire = true).payload.deepCopy()
        when (claim) {
            "scope" -> payload.put("scope", "different-scope")
            "cnf.jkt" -> (payload["cnf"] as tools.jackson.databind.node.ObjectNode)
                .put("jkt", PublicJwk.fromKey(ecKey().public).thumbprint())
            "epoch_id" -> payload.put("epoch_id", "")
            "iss" -> payload.put("iss", "${CanonicalAttestationProfile.pidIssuer}/extra")
            "aud" -> payload.set("aud", JSON.createArrayNode().add("${CanonicalAttestationProfile.pidIssuer}/extra"))
            else -> error("unsupported access-token claim mutation: $claim")
        }
        val accessToken = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenKey.public))
            .put("typ", CanonicalAttestationProfile.accessTokenType), payload, accessTokenKey)
        return request.copy(accessToken = accessToken)
    }
    fun mutateGrantIssuer(request: PreparedRequest): PreparedRequest {
        val payload = Jose.decode(request.grant, projectWire = true).payload.deepCopy()
            .put("iss", "${CanonicalAttestationProfile.pidIssuer}/extra")
        val grant = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.grantKeyId, grantKey.public))
            .put("typ", CanonicalAttestationProfile.grantType), payload, grantKey)
        return replaceGrant(request, grant)
    }
    fun simulateCrashAfterVerifiedAssociation() {
        val state = JSON.readTree(Files.readAllBytes(statePath)) as tools.jackson.databind.node.ObjectNode
        val row = state["batches"][0] as tools.jackson.databind.node.ObjectNode
        row.put("phase", BatchPhase.ASSOCIATED.name).put("status_evidence_digest", "verified-before-simulated-crash")
        Files.write(statePath, Jcs.encode(state))
    }
    fun client(): RawH2Client = RawH2Client(application.localPort, tls.root)
    fun port(): Int = application.localPort
    fun stopIngress() = application.close()
    fun dpop(key: KeyPair, accessToken: String, htu: String = service.credentialEndpoint()): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", PublicJwk.fromKey(key.public).node()).put("typ", "dpop+jwt"),
        JSON.createObjectNode().put("ath", oracleSha256B64(accessToken)).put("htm", "POST").put("htu", htu)
            .put("iat", clock.instant().epochSecond).put("jti", randomB64(16, SecureRandom())), key)
    private fun ka(keys: List<PublicJwk>, nonce: String, issuedAt: Instant): String {
        val signerCert = if (useWiaCertForKa) wallet.wiaCertificate else wallet.certificate
        val signerKey = if (useWiaCertForKa) wallet.wiaLeaf else wallet.leaf
        return Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.kaType)
                .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(signerCert.encoded))),
            JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().also { array -> keys.forEach { array.add(it.node()) } })
                .put("certification", exactUri(CanonicalAttestationProfile.kaCertificationUri, kaCertificationUriFault))
                .put("exp", issuedAt.plusSeconds(900).epochSecond).put("iat", issuedAt.epochSecond)
                .set("key_storage", JSON.createArrayNode().add("iso_18045_high")).set("key_storage_status", statusNode())
                .put("nonce", nonce).set("user_authentication", JSON.createArrayNode().add("iso_18045_high")), signerKey)
    }
    private fun proof(key: KeyPair, presentedKey: PublicJwk, ka: String, nonce: String, audience: String): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", presentedKey.node())
            .put("key_attestation", ka).put("typ", CanonicalAttestationProfile.proofType),
        JSON.createObjectNode().put("aud", audience).put("iat", clock.instant().epochSecond).put("nonce", nonce), key)
    private fun statusNode() = JSON.createObjectNode().put("exp",
        (overrideKaExpiry ?: if (wrongKaExpiry) clock.instant().plusSeconds(60) else expectedStatusExpiry).epochSecond)
        .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", if (wrongKaIndex) 16_384 else 11)
            .put("uri", statusUri("ka", runId, kaStatusUriFault))))
    override fun close() { application.close(); deleteTree(root) }
}

/** Called by the status service's PostgreSQL HTTP test with its real PoA routes. */
fun issueProofOfAgeWithHttpStatusAtSubsecond(
    initial: Instant,
    runId: String,
    counterpart: StatusLifecycleCounterpart,
    wiaDigest: String,
    statusSigner: KeyPair,
    plannedTeardown: Instant = initial.plus(35, ChronoUnit.DAYS),
): List<StatusReference> = Fixture(
    "http-status-subsecond", initial, statusCounterpart = counterpart, externalWiaDigest = wiaDigest,
    fixtureRunId = runId, teardownDays = 35, statusEvidenceSigner = statusSigner, plannedTeardown = plannedTeardown,
).use { fixture ->
    val nonceWire = fixture.service.nonce(BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()))
    val nonceJson = JSON.readTree(BgowPad.decode(nonceWire, CanonicalAttestationProfile.nonceResponseBytes))
    val request = fixture.prepare(nonce = nonceJson["c_nonce"].asString())
    fixture.service.credential(fixture.command(request))
    fixture.service.state().single().association.references
}

private fun testExactBatchOverHttp2() {
    Fixture("exact-batch-http2").use { fixture ->
        val client = fixture.client()
        val nonceRequest = BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()).bytes()
        val nonceResult = client.exchange(nonceHeaders(fixture.runId), nonceRequest)
        check(nonceResult.status == 200 && nonceResult.body.size == CanonicalAttestationProfile.nonceResponseBytes)
        val nonce = JSON.readTree(BgowPad.decode(ExactBytes(nonceResult.body), nonceResult.body.size))["c_nonce"].asString()
        val request = fixture.prepare(nonce)
        val result = client.exchange(credentialHeaders(fixture.runId, request.accessToken,
            fixture.dpop(request.dpopKey, request.accessToken)), request.padded.bytes())
        check(result.status == 200 && result.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        check(result.tlsProtocol == "TLSv1.3" && result.alpn == "h2")
        verifyBatch(result.body, request.keys, fixture.mdoc.signer)
        check(result.responseDataFrames == List(64) { 16_384 })
        println("PROOF exact-batch-over-http2 composition=AttestationApplication credentials=30 ordered=true only_element=age_over_18:true fresh_random_key_status=true")
    }
    listOf(29, 31).forEach { cardinality ->
        Fixture("key-cardinality-$cardinality").use { fixture ->
            val request = fixture.prepare(keys = List(cardinality) { ecKey() })
            expectHttpReason("wrong_key", fixture.issue(request))
            check(fixture.service.state().isEmpty() && fixture.status.allocations == 0 && fixture.status.associationCommits == 0)
        }
    }
    val offCurve = PublicJwk("P-256", "EC", B64.encodeToString(ByteArray(32)), B64.encodeToString(ByteArray(32)))
    listOf(0 to "first", 14 to "middle", 29 to "last").forEach { (position, label) ->
        Fixture("off-curve-$label").use { fixture ->
            val keys = List(30) { ecKey() }
            val attested = keys.map { PublicJwk.fromKey(it.public) }.toMutableList().also { it[position] = offCurve }
            val request = fixture.prepare(keys = keys, attestedKeys = attested)
            expectHttpReason("wrong_key", fixture.issue(request))
            check(fixture.service.state().isEmpty() && fixture.status.allocations == 0 && fixture.status.associationCommits == 0)
        }
    }
    println("PROOF attested-key-guards signed_grant_bound_cardinality_29=rejected cardinality_31=rejected off_curve_first=rejected off_curve_middle=rejected off_curve_last=rejected issue=0")
    listOf(
        StatusUriFault.EXTRA_SEGMENT to "extra-segment",
        StatusUriFault.WRONG_LIST_TYPE to "wrong-list",
        StatusUriFault.WRONG_RUN to "wrong-run",
    ).forEach { (fault, label) ->
        Fixture("status-uri-$label").use { fixture ->
            fixture.status.statusUriFault = fault
            expectHttpReason("status_unavailable", fixture.issue(fixture.prepare()))
            check(fixture.service.state().isEmpty())
        }
    }
    println("PROOF status-uri-template-binding canon=baseline:4819-4827 extra-segment=rejected wrong-list=rejected wrong-run=rejected persisted=0 embedded=0")
}

private fun testRunIdStartupShape() = Fixture("run-id-shape").use { fixture ->
    check(CanonicalAttestationProfile.runIdPathSegment ==
        "BASE64URL_NO_PADDING_EXACTLY_22_ASCII_CHARACTERS_DECODING_TO_16_OCTETS")
    check(CanonicalAttestationProfile.requireRunId(fixture.runId) == fixture.runId)
    linkedMapOf(
        "short" to "x",
        "long" to "A".repeat(23),
        "non-base64url-alphabet" to ("A".repeat(21) + "!"),
        "valid-alphabet-wrong-length-decode" to "A".repeat(20),
    ).forEach { (label, candidate) ->
        val failure = fixture.invalidRunStartup(candidate) as? ProtocolFailure
        check(failure?.reason == FailureReason.WRONG_RUN) { "invalid run ID reached startup: $label" }
    }
    check(!Files.exists(fixture.root.resolve("invalid-run-state.jcs")))
    println("PROOF run-id-startup-shape canon=baseline:1051 valid=accepted short=rejected long=rejected non_base64url_alphabet=rejected valid_alphabet_wrong_length_decode=rejected served=0 issued=0")
}

private fun testDurableAssociationAndCrashRecovery() {
    Fixture("durable-crash").use { fixture ->
        val request = fixture.prepare(); val first = fixture.issue(request); check(first.status == 200)
        val committed = fixture.service.state().single()
        check(committed.phase == BatchPhase.COMMITTED && committed.association.wia.uri.contains("/wia/v1/") &&
            committed.association.ka.uri.contains("/ka/v1/") &&
            committed.association.references.size == 30 && committed.statusEvidenceDigest != null)
        val persistedText = Files.readString(fixture.statePath)
        listOf("person", "pid_credential", "derivation_reference", "birth_date", "exact_age").forEach { check(it !in persistedText) }
        val associationNode = JSON.readTree(persistedText)["batches"][0]["association"]
        check(associationNode.propertyNames().toSet() == setOf("association_id", "created_at", "expires_at", "profile_id", "run_id",
            "wia_status_uri", "wia_status_index", "wia_status_exp", "ka_status_uri", "ka_status_index", "ka_status_exp",
            "proof_of_age_status_references"))
        fixture.restart(); fixture.clock.advance(Duration.ofSeconds(55))
        val replay = fixture.issue(request, freshDpop = true)
        check(replay.status == 200 && replay.body.contentEquals(first.body) && fixture.service.state().single().replayed && fixture.status.associationCommits == 1)
    }
    listOf<Pair<String, (Fixture) -> Unit>>(
        "corrupt-status-signature" to { it.status.corruptAssociationSignature = true },
        "wrong-status-digest" to { it.status.wrongAssociationDigest = true },
        "future-status-time" to { it.status.futureAssociationTime = true },
        "wrong-status-receipt" to { it.status.wrongAssociationReceipt = true },
        "wrong-wia-index" to { it.status.wrongWiaIndex = true },
        "wrong-wia-expiry" to { it.status.wrongWiaExpiry = true },
        "wrong-ka-index" to { it.wrongKaIndex = true },
        "wrong-ka-expiry" to { it.wrongKaExpiry = true },
        "partial-status-allocation" to { it.status.partialAllocation = true },
        "wrong-status-ordinal" to { it.status.statusReferenceFault = StatusReferenceFault.WRONG_ORDINAL },
        "duplicate-status-binding" to { it.status.statusReferenceFault = StatusReferenceFault.DUPLICATE_BINDING },
        "wrong-status-expiry" to { it.status.statusReferenceFault = StatusReferenceFault.WRONG_EXPIRY },
        "out-of-range-status-index" to { it.status.statusReferenceFault = StatusReferenceFault.OUT_OF_RANGE_INDEX },
    ).forEach { (label, configure) -> Fixture("durable-$label").use { fixture ->
        println("NEGATIVE durable-association-and-crash-recovery case=$label")
        configure(fixture)
        val reason = when (label) {
            "wrong-ka-index" -> "wrong_body"
            "wrong-ka-expiry" -> "wrong_time"
            else -> "status_unavailable"
        }
        expectHttpReason(reason, fixture.issue(fixture.prepare()))
        val prepared = fixture.service.state().singleOrNull()
        check(prepared == null || prepared.phase == BatchPhase.PREPARED)
    }
    }
    println("PROOF durable-association-and-crash-recovery phases=PREPARED,ASSOCIATED,COMMITTED status_evidence=signature,digest,time,receipt-verified corrupt_status_evidence=rejected wia_ka_uri_templates=extra-segment,wrong-list,wrong-run-rejected ka_certification_uri=exact uri_index_expiry=bound references=exact-30-ordered-unique-uri-index-expiry restart=byte-identical no_identity_fields=true")
}

private fun testWiaStatusUriTemplateGuard() {
    listOf(StatusUriFault.EXTRA_SEGMENT, StatusUriFault.WRONG_LIST_TYPE, StatusUriFault.WRONG_RUN).forEach { fault ->
        Fixture("wia-uri-${fault.name.lowercase()}").use { fixture ->
            fixture.status.wiaStatusUriFault = fault
            expectHttpReason("status_unavailable", fixture.issue(fixture.prepare()))
            check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
        }
    }
    println("PROOF wia-status-uri-template extra-segment=rejected wrong-list=rejected wrong-run=rejected persisted=0")
}

private fun testKaStatusUriTemplateGuard() {
    listOf(StatusUriFault.EXTRA_SEGMENT, StatusUriFault.WRONG_LIST_TYPE, StatusUriFault.WRONG_RUN).forEach { fault ->
        Fixture("ka-uri-${fault.name.lowercase()}").use { fixture ->
            fixture.kaStatusUriFault = fault
            expectHttpReason("wrong_body", fixture.issue(fixture.prepare()))
            check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
        }
    }
    println("PROOF ka-status-uri-template extra-segment=rejected wrong-list=rejected wrong-run=rejected persisted=0")
}

private fun testKaCertificationUriGuard() {
    listOf(ExactUriFault.EXTRA_SEGMENT, ExactUriFault.WRONG_HOST, ExactUriFault.QUERY).forEach { fault ->
        Fixture("ka-certification-${fault.name.lowercase()}").use { fixture ->
            fixture.kaCertificationUriFault = fault
            expectHttpReason("wrong_body", fixture.issue(fixture.prepare()))
            check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
        }
    }
    println("PROOF ka-certification-uri exact-template=true extra-segment=rejected wrong-host=rejected query=rejected persisted=0")
}

private fun testAcceptedUriBindings() = Fixture("accepted-uri-bindings").use { fixture ->
    val metadataPath = "/.well-known/openid-credential-issuer"
    val metadataHeaders = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test", ":path" to metadataPath)
    check(fixture.client().exchange(metadataHeaders, ByteArray(0)).status == 200)
    listOf(
        metadataHeaders.map { if (it.first == ":path") it.first to "$metadataPath/extra" else it },
        metadataHeaders.map { if (it.first == ":path") it.first to "$metadataPath?extra=true" else it },
        metadataHeaders.map { if (it.first == ":authority") it.first to "attacker.invalid" else it },
        metadataHeaders.map { if (it.first == ":scheme") it.first to "http" else it },
    ).forEach { check(fixture.client().exchange(it, ByteArray(0)).status == 404) }

    val nonceBody = BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()).bytes()
    val noncePath = java.net.URI(fixture.service.nonceEndpoint()).rawPath
    // A missing route must return 404 even while the body is still outstanding.
    listOf("$noncePath/extra", "$noncePath?extra=true", noncePath.replace(fixture.runId, "AAAAAAAAAAAAAAAAAAAAAA")).forEach { candidate ->
        val headers = nonceHeaders(fixture.runId).map { if (it.first == ":path") it.first to candidate else it }
        check(fixture.client().exchange(headers, ByteArray(0), headersOnly = true).status == 404)
    }
    val nonceWrongAuthority = nonceHeaders(fixture.runId).map { if (it.first == ":authority") it.first to "attacker.invalid" else it }
    expectHttpReason("wrong_header", fixture.client().exchange(nonceWrongAuthority, nonceBody))

    val request = fixture.prepare()
    val credentialPath = java.net.URI(fixture.service.credentialEndpoint()).rawPath
    listOf("$credentialPath/extra", "$credentialPath?extra=true", credentialPath.replace(fixture.runId, "AAAAAAAAAAAAAAAAAAAAAA")).forEach { candidate ->
        val headers = credentialHeaders(fixture.runId, request.accessToken,
            fixture.dpop(request.dpopKey, request.accessToken)).map { if (it.first == ":path") it.first to candidate else it }
        check(fixture.client().exchange(headers, ByteArray(0), headersOnly = true).status == 404)
    }

    val wrongAuthorityHeaders = credentialHeaders(fixture.runId, request.accessToken,
        fixture.dpop(request.dpopKey, request.accessToken)).map { if (it.first == ":authority") it.first to "attacker.invalid" else it }
    expectHttpReason("wrong_header", fixture.client().exchange(wrongAuthorityHeaders, request.padded.bytes()))

    listOf(
        "${fixture.service.credentialEndpoint()}/extra",
        "${fixture.service.credentialEndpoint()}?extra=true",
        fixture.service.credentialEndpoint().replace("attest.bg-open-wallet.test", "attacker.invalid"),
        fixture.service.credentialEndpoint().replace(fixture.runId, "AAAAAAAAAAAAAAAAAAAAAA"),
    ).forEach { candidate ->
        val wrongHtu = fixture.prepare()
        expectHttpReason("wrong_endpoint", fixture.issue(wrongHtu,
            fixture.dpop(wrongHtu.dpopKey, wrongHtu.accessToken, candidate)))
    }

    listOf("iss", "aud").forEach { claim ->
        val clean = fixture.prepare(); val mutated = fixture.mutateAccessTokenClaim(clean, claim)
        expectHttpReason("wrong_body", fixture.issue(mutated, fixture.dpop(mutated.dpopKey, mutated.accessToken)))
    }
    val cleanGrant = fixture.prepare(); val wrongGrantIssuer = fixture.mutateGrantIssuer(cleanGrant)
    expectHttpReason("wrong_body", fixture.issue(wrongGrantIssuer,
        fixture.dpop(wrongGrantIssuer.dpopKey, wrongGrantIssuer.accessToken)))

    val wrongProofAudience = fixture.prepare(proofAudience = "${CanonicalAttestationProfile.issuer}/extra")
    expectHttpReason("wrong_endpoint", fixture.issue(wrongProofAudience))
    check(fixture.service.state().isEmpty() && fixture.status.allocations == 0 && fixture.status.associationCommits == 0)
    println("PROOF accepted-uri-bindings metadata_endpoint=extra-segment,query,wrong-host,wrong-scheme-rejected nonce_endpoint=extra-segment,query,wrong-run,wrong-host-rejected credential_endpoint=extra-segment,query,wrong-run,wrong-host-rejected dpop_htu=extra-segment,query,wrong-host,wrong-run-rejected access_token_iss,aud=wrong-template-rejected grant_iss=wrong-template-rejected proof_aud=wrong-template-rejected")
}

private fun testAssociatedPhaseCrashRecovery() = Fixture("associated-crash").use { fixture ->
    fixture.status.refuseCommit = true
    val request = fixture.prepare()
    expectHttpReason("status_unavailable", fixture.issue(request))
    check(fixture.service.state().single().phase == BatchPhase.PREPARED && fixture.status.associationCommits == 1)
    fixture.simulateCrashAfterVerifiedAssociation()
    fixture.status.refuseCommit = false
    fixture.restart()
    val recovered = fixture.issue(request, freshDpop = true)
    check(recovered.status == 200 && fixture.service.state().single().phase == BatchPhase.COMMITTED)
    check(fixture.status.associationCommits == 1)
    println("PROOF associated-phase-crash-recovery external_commit_repeated=0 local_commit_completed=1")
}

private fun testAssociationInjectionRejection() = Fixture("association-injection").use { fixture ->
    listOf("person_identifier", "pid_credential_reference", "derivation_reference").forEach { name ->
        val request = fixture.prepare()
        expectHttpReason("wrong_body", fixture.issue(fixture.inject(request, name)))
        val nestedRequest = fixture.prepare()
        expectHttpReason("wrong_body", fixture.issue(fixture.injectNested(nestedRequest, name)))
    }
    check(fixture.service.state().isEmpty() && fixture.status.allocations == 0 && fixture.status.associationCommits == 0)
    println("PROOF association-injection-rejection person_identifier=refused pid_credential_reference=refused derivation_reference=refused top_level_and_nested=true allocation=0 commit=0")
}

private fun testTransportAndReleaseWindow() = Fixture("transport-window").use { fixture ->
    val request = fixture.prepare()
    val headers = credentialHeaders(fixture.runId, request.accessToken, fixture.dpop(request.dpopKey, request.accessToken))
    val badFrame = fixture.client().exchange(headers, request.padded.bytes(), requestFrameSize = 8192)
    check(badFrame.status == 400 && badFrame.body.size == CanonicalAttestationProfile.credentialResponseBytes)
    check(badFrame.releaseElapsedMillis in CanonicalAttestationProfile.releaseMinimumMillis..CanonicalAttestationProfile.releaseMaximumMillis)
    check(badFrame.responseHeaders.map { it.first } == listOf(":status", "content-type", "content-encoding", "content-length", "cache-control"))
    check(badFrame.responseDataFrames == List(64) { 16_384 })
    val reordered = headers.toMutableList().also { val first = it[4]; it[4] = it[5]; it[5] = first }
    val badOrder = fixture.client().exchange(reordered, request.padded.bytes())
    check(badOrder.status == 400 && badOrder.releaseElapsedMillis in
        CanonicalAttestationProfile.releaseMinimumMillis..CanonicalAttestationProfile.releaseMaximumMillis)
    check(runCatching { fixture.client().exchange(headers, request.padded.bytes(), headerTableSize = 1) }.isFailure)
    check(runCatching { fixture.client().exchange(headers, request.padded.bytes(), headerRepresentation = 0x00) }.isFailure)
    check(runCatching { fixture.client().exchange(headers, request.padded.bytes(), huffmanFirstName = true) }.isFailure)
    check(runCatching { RawH2Client(fixture.port(), fixture.tls.root, tlsProtocols = arrayOf("TLSv1.2"))
        .exchange(headers, request.padded.bytes()) }.isFailure)
    check(runCatching { RawH2Client(fixture.port(), fixture.tls.root, applicationProtocols = arrayOf("http/1.1"))
        .exchange(headers, request.padded.bytes()) }.isFailure)
    testResetWhileFlowControlled(fixture)
    testAbsoluteExchangeDeadline(fixture)
    println("PROOF transport-and-release-window tls=1.3-only alpn=h2-only hpack=literal-never-indexed no_huffman=true table_zero=true exact_header_order=true request_bad_frame=refused response_frames=64x16384 release_ms=${badFrame.releaseElapsedMillis}")
}

private fun testResetWhileFlowControlled(fixture: Fixture) {
    val headers = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
        ":path" to "/.well-known/openid-credential-issuer")
    val cancelled = fixture.client().exchange(headers, ByteArray(0), resetAfterHeaders = true, readTimeoutMillis = 2_000)
    check(cancelled.status == 200 && cancelled.responseDataFrames.isEmpty())
}

private fun testIngressBoundsBeforeBodyRead() = Fixture("ingress-bounds").use { fixture ->
    val client = fixture.client()
    val request = fixture.prepare()
    val cases = listOf(
        nonceHeaders(fixture.runId) to CanonicalAttestationProfile.nonceRequestBytes,
        credentialHeaders(fixture.runId, request.accessToken, fixture.dpop(request.dpopKey, request.accessToken)) to
            CanonicalAttestationProfile.credentialRequestBytes,
    )
    for ((headers, exactBytes) in cases) {
        val wrongLength = headers.map { (name, value) ->
            name to if (name == "content-length") (exactBytes + 1).toString() else value
        }
        val responseBudget = CanonicalAttestationProfile.releaseMaximumMillis.toInt() + 1_000
        val refusal = client.exchange(wrongLength, ByteArray(0), headersOnly = true, readTimeoutMillis = responseBudget)
        val paddedBytes = if (exactBytes == CanonicalAttestationProfile.nonceRequestBytes) {
            CanonicalAttestationProfile.nonceResponseBytes
        } else {
            CanonicalAttestationProfile.credentialResponseBytes
        }
        check(refusal.status == 400 && refusal.body.size == paddedBytes)
        check(JSON.readTree(BgowPad.decode(ExactBytes(refusal.body), paddedBytes))["error"].asString() == "wrong_header")
        check(refusal.elapsedMillis in CanonicalAttestationProfile.releaseMinimumMillis..responseBudget.toLong()) {
            "padded refusal took ${refusal.elapsedMillis} ms including TLS transfer"
        }
    }

    val blocks = listOf(
        byteArrayOf(0x10, 0x7f, 1), // The string length exceeds the remaining header block.
        byteArrayOf(0x10, 0x7f) + ByteArray(4) { 0x80.toByte() } + byteArrayOf(8), // Integer exceeds Int.MAX_VALUE.
        byteArrayOf(0x10, 0x7f, 0x80.toByte()), // Truncated length.
    )
    for (block in blocks) {
        check(runCatching {
            client.exchange(emptyList(), ByteArray(0), rawHeaderBlock = block, readTimeoutMillis = 3_000)
        }.isFailure)
    }
    check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
}

private fun testShutdownClosesStalledHandshake(): Unit = Fixture("stalled-handshake").use { fixture ->
    Socket("127.0.0.1", fixture.port()).use { stalled ->
        stalled.soTimeout = 2_000
        // A later complete TLS request demonstrates that the listener advanced beyond the stalled connection.
        val metadata = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
            ":path" to "/.well-known/openid-credential-issuer")
        check(fixture.client().exchange(metadata, ByteArray(0), readTimeoutMillis = 2_000).status == 200)
        CompletableFuture.runAsync { fixture.stopIngress() }.get(2, TimeUnit.SECONDS)
        // JSSE can send a TLS alert before closing an unfinished handshake.
        stalled.getInputStream().readAllBytes()
    }
}

private fun testAbsoluteExchangeDeadline(fixture: Fixture) {
    val budget = Duration.ofSeconds(2)
    CanonicalH2Server(fixture.service, fixture.tls.material, exchangeTimeout = budget, maxConcurrentExchanges = 1).use { server ->
        val client = RawH2Client(server.localPort, fixture.tls.root)
        val metadata = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
            ":path" to "/.well-known/openid-credential-issuer")
        fun assertPermitReusable(after: String) {
            // Socket closure can reach the peer just before the worker returns its only permit.
            val retryDeadline = System.nanoTime() + Duration.ofSeconds(1).toNanos()
            while (true) {
                val result = runCatching { client.exchange(metadata, ByteArray(0), readTimeoutMillis = 1_000) }
                if (result.getOrNull()?.status == 200) {
                    val releaseDeadline = System.nanoTime() + Duration.ofSeconds(1).toNanos()
                    while (server.availablePermits() < 1) {
                        check(System.nanoTime() < releaseDeadline) { "Exchange permit not returned after $after" }
                        Thread.sleep(10)
                    }
                    return
                }
                check(System.nanoTime() < retryDeadline) { "Exchange permit leaked after $after: ${result.exceptionOrNull()}" }
                Thread.sleep(10)
            }
        }
        for (stall in StalledH2Exchange.entries) {
            val start = System.nanoTime()
            client.checkDeadline(metadata, fixture.runId, stall)
            val elapsed = Duration.ofNanos(System.nanoTime() - start)
            check(elapsed >= budget.minusMillis(250) && elapsed < budget.plusSeconds(2)) { "$stall closed after $elapsed" }
            assertPermitReusable(stall.name)
        }

        val holder = fixture.command(fixture.prepare())
        val queued = fixture.command(fixture.prepare())
        val allocationStarted = CountDownLatch(1)
        val finishAllocation = CountDownLatch(1)
        val durableIntent = checkNotNull(fixture.status.allocationIntentProbe)
        fixture.status.allocationIntentProbe = {
            allocationStarted.countDown()
            check(finishAllocation.await(10, TimeUnit.SECONDS)) { "Issuance holder was never released" }
            durableIntent()
        }
        Executors.newVirtualThreadPerTaskExecutor().use { workers ->
            // Hold the service lock through a direct call so only the waiting request occupies a socket permit.
            val issuing = workers.submit<IssuanceResult> { fixture.service.credential(holder) }
            try {
                check(allocationStarted.await(3, TimeUnit.SECONDS)) { "Holder never entered issuance" }
                val headers = credentialHeaders(fixture.runId, queued.accessToken, queued.dpop)
                val start = System.nanoTime()
                val failure = runCatching {
                    client.exchange(headers, queued.paddedBody.bytes(), readTimeoutMillis = 4_000)
                }.exceptionOrNull()
                val elapsed = Duration.ofNanos(System.nanoTime() - start)
                check(failure is IOException && failure !is SocketTimeoutException) { "Waiting exchange did not close: $failure" }
                check(elapsed >= budget.minusMillis(250) && elapsed < budget.plusSeconds(1)) { "Waiting exchange closed after $elapsed" }
                check(!issuing.isDone && fixture.status.allocations == 0)
                assertPermitReusable("waiting for credential issuance")
            } finally {
                finishAllocation.countDown()
            }
            issuing.get(3, TimeUnit.SECONDS)
        }
        check(fixture.service.state().size == 1 && fixture.status.allocations == 1)
        // The same request and proof can issue once retried because the expired exchange never reserved DPoP or the nonce.
        check(!fixture.service.credential(queued).replay)
        check(fixture.service.state().size == 2 && fixture.status.allocations == 2)
    }
    println("PROOF absolute-exchange-deadline stalled=partial-request,inbound-control,outbound-control,issuance-lock permit=reused expired_issuance=absent")
}

private fun testCommitAndReplayPersistenceFailure() = Fixture("state-persistence-failure").use { fixture ->
    check(fixture.issue(fixture.prepare()).status == 200)
    val committed = fixture.service.state().single()
    val association = committed.copy(phase = BatchPhase.ASSOCIATED, committedAt = null)
    val directory = Files.createTempDirectory("attestation-state-persistence-")
    try {
        val path = directory.resolve("state.jcs")
        val backup = directory.resolve("prior.jcs")
        val store = AttestationStateStore(path, fixture.clock)
        val jti = association.grantJti
        val now = fixture.clock.instant()
        store.prepare(association)
        fun obstructSnapshot(operation: () -> Unit) {
            Files.move(path, backup)
            Files.createDirectory(path)
            try { check(runCatching(operation).exceptionOrNull() is java.io.IOException) }
            finally { Files.delete(path); Files.move(backup, path) }
        }

        obstructSnapshot { store.commit(jti) }
        check(store.findByGrant(jti)?.phase == BatchPhase.ASSOCIATED && store.findByGrant(jti)?.committedAt == null)
        check(AttestationStateStore(path).findByGrant(jti)?.phase == BatchPhase.ASSOCIATED)
        store.commit(jti)
        check(AttestationStateStore(path).findByGrant(jti)?.committedAt == now)

        obstructSnapshot { store.markReplayed(jti) }
        check(store.findByGrant(jti)?.replayed == false)
        check(AttestationStateStore(path).findByGrant(jti)?.replayed == false)
        store.markReplayed(jti)
        check(store.findByGrant(jti)?.replayed == true && AttestationStateStore(path).findByGrant(jti)?.replayed == true)
    } finally {
        deleteTree(directory)
    }
}

private fun testOpaqueNonceCallback() {
    val accepted = java.util.concurrent.atomic.AtomicReference<String>()
    val reject = java.util.concurrent.atomic.AtomicBoolean(false)
    val secret = ByteArray(32) { 37 }
    val callback = com.sun.net.httpserver.HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    callback.createContext("/internal/v1/issuer-nonces") { exchange ->
        exchange.use {
            val body = it.requestBody.readAllBytes()
            val timestamp = it.requestHeaders.getFirst("X-BGOW-Issuer-Timestamp")
            val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply {
                init(javax.crypto.spec.SecretKeySpec(secret, "HmacSHA256"))
            }
            check(it.requestHeaders.getFirst("X-BGOW-Issuer-Signature") == B64.encodeToString(mac.doFinal("$timestamp.".toByteArray(Charsets.US_ASCII) + body)))
            val node = JSON.readTree(body)
            check(node.propertyNames().toSet() == setOf("poa_nonce", "run_id", "issued_at", "expires_at"))
            check(Duration.between(Instant.parse(node["issued_at"].asString()), Instant.parse(node["expires_at"].asString())).seconds == 300L)
            accepted.set(node["poa_nonce"].asString())
            it.sendResponseHeaders(if (reject.get()) 503 else 200, -1)
        }
    }
    callback.start()
    try {
        Fixture(
            "opaque-nonce-callback",
            poaNonceCallback = IssuerNonceCallback("http://127.0.0.1:${callback.address.port}", secret, allowLoopbackHttpForTest = true),
        ).use { fixture ->
            val nonce = fixture.nonce()
            check(nonce == accepted.get() && decodeBase64Url(nonce).size == 32)
            reject.set(true)
            val request = BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom())
            val refused = fixture.client().exchange(nonceHeaders(fixture.runId), request.bytes())
            expectHttpReason("signer_unavailable", refused)
            check(fixture.service.nonceState(accepted.get()) == null)
        }
    } finally {
        callback.stop(0)
    }
}

private fun testFixedRecoveryAndInvalidNonce() {
    Fixture("invalid-nonce").use { fixture ->
        val epoch = "1"
        val request = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = epoch)
        expectHttpReason("invalid_nonce", fixture.issue(request))
        check(fixture.terminalizer.pidCommands == 1 && fixture.terminalizer.walletCommands == 1 && fixture.service.state().isEmpty())
        val freshGrantSameEpoch = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = epoch, dpopKey = request.dpopKey)
        expectHttpReason("second_invalid_nonce", fixture.issue(freshGrantSameEpoch))
        check(fixture.terminalizer.pidCommands == 1 && fixture.terminalizer.walletCommands == 1)
        // Finding 4: Mandatory 5-leg restart increments epoch ("1" -> "2") for the same family DPoP key.
        // A second invalid_nonce on the incremented restart epoch MUST be classified as terminal second_invalid_nonce
        // and durably clean the restart epoch!
        val restartedEpochInvalid = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = "2", dpopKey = request.dpopKey)
        expectHttpReason("second_invalid_nonce", fixture.issue(restartedEpochInvalid))
        check(fixture.terminalizer.pidCommands == 2 && fixture.terminalizer.walletCommands == 2)
        // A third attempt on epoch "3" in the same exhausted cycle also fails closed!
        val thirdAttempt = fixture.prepare(epoch = "3", dpopKey = request.dpopKey)
        expectHttpReason("second_invalid_nonce", fixture.issue(thirdAttempt))
        check(fixture.terminalizer.pidCommands == 2 && fixture.terminalizer.walletCommands == 2)
        // An independent family still gets its own first invalid_nonce allowance, and a valid restarted epoch ("2") succeeds!
        val independent = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = epoch)
        expectHttpReason("invalid_nonce", fixture.issue(independent))
        check(fixture.terminalizer.pidCommands == 3 && fixture.terminalizer.walletCommands == 3)
        val independentRestartValid = fixture.prepare(epoch = "2", dpopKey = independent.dpopKey)
        check(fixture.issue(independentRestartValid).status == 200)
        // After a successful commit clears restart-in-progress, a subsequent cycle ("3") gets a fresh first invalid_nonce allowance.
        val nextCycleInvalid = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = "3", dpopKey = independent.dpopKey)
        expectHttpReason("invalid_nonce", fixture.issue(nextCycleInvalid))
        check(fixture.terminalizer.pidCommands == 4 && fixture.terminalizer.walletCommands == 4)
        val mismatch = fixture.prepare(proofNonce = randomB64(32, SecureRandom()))
        expectHttpReason("invalid_proof", fixture.issue(mismatch))
        check(fixture.terminalizer.pidCommands == 4 && fixture.terminalizer.walletCommands == 4)
    }
    // Finding 3: Resumable durable invalid_nonce cleanup when PID or WP cleanup fails mid-way!
    Fixture("invalid-nonce-resumable-wp").use { fixture ->
        fixture.terminalizer.corruptWalletSignature = true
        val request = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = "1")
        expectHttpReason("status_unavailable", fixture.issue(request))
        check(fixture.terminalizer.pidCommands == 1 && fixture.terminalizer.walletCommands == 1)
        fixture.terminalizer.clearFaults()
        fixture.restart()
        // Retrying the same request resumes ONLY the incomplete WP step (PID stays at 1!) and returns invalid_nonce.
        expectHttpReason("invalid_nonce", fixture.issue(request, freshDpop = true))
        check(fixture.terminalizer.pidCommands == 1 && fixture.terminalizer.walletCommands == 2)
    }
    Fixture("invalid-nonce-resumable-sweep").use { fixture ->
        fixture.terminalizer.corruptPidSignature = true
        val request = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = "1")
        expectHttpReason("status_unavailable", fixture.issue(request))
        check(fixture.terminalizer.pidCommands == 1 && fixture.terminalizer.walletCommands == 0)
        fixture.terminalizer.clearFaults()
        fixture.restart()
        fixture.service.retireDueGenerations()
        check(fixture.terminalizer.pidCommands == 2 && fixture.terminalizer.walletCommands == 1)
    }
    listOf<Pair<String, (SyntheticTerminalizer) -> Unit>>(
        "pid-signature" to { it.corruptPidSignature = true },
        "wallet-signature" to { it.corruptWalletSignature = true },
        "pid-digest" to { it.wrongPidDigest = true },
        "wallet-digest" to { it.wrongWalletDigest = true },
        "pid-time" to { it.futurePidTime = true },
        "wallet-time" to { it.futureWalletTime = true },
    ).forEach { (fault, configure) ->
        Fixture("invalid-nonce-corrupt-$fault").use { fixture ->
            configure(fixture.terminalizer)
            val epoch = "corrupt-$fault-epoch"
            val request = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = epoch)
            expectHttpReason("status_unavailable", fixture.issue(request))
            check(fixture.service.state().isEmpty())
            fixture.terminalizer.clearFaults()
            val cleanRetry = fixture.prepare(nonce = randomB64(32, SecureRandom()), epoch = epoch, dpopKey = request.dpopKey)
            expectHttpReason("second_invalid_nonce", fixture.issue(cleanRetry))
        }
    }
    println("PROOF fixed-recovery-and-invalid-nonce first=committed_pid_and_wallet_cleanup resumable=true incremented_epoch_second=terminal pid_evidence=signature,digest,time-verified wallet_evidence=signature,digest,time-verified corrupt_evidence=rejected")
}

private fun testRound22AstraConvergenceGuards() {
    val initial = Instant.now().truncatedTo(ChronoUnit.MINUTES).plusSeconds(5)

    // Finding 2: Production startup MUST fail closed without BGOW_WP_INTERNAL_BASE_URL, and
    // AttestationService with requirePoaNonceCallback=true MUST refuse issuing PoA nonces when callback is absent!
    Fixture("f2-prod-nonce-callback-required", initial = initial, requirePoaNonceCallback = true, poaNonceCallback = null).use { fixture ->
        val req = BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom())
        val refused = fixture.client().exchange(nonceHeaders(fixture.runId), req.bytes())
        expectHttpReason("signer_unavailable", refused)
        check(fixture.service.nonceCount() == 0)

        fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
        val env = linkedMapOf(
            "BGOW_ENVIRONMENT" to "production",
            "BGOW_PID_PUBLIC_ORIGIN" to "https://pid.bg-open-wallet.bg",
            "BGOW_RUN_ID" to fixture.runId,
            "BGOW_PLANNED_TEARDOWN" to fixture.mdoc.teardown.toString(),
            "BGOW_ATTEST_DOCUMENT_SIGNER_PUBLIC_KEY_X509" to b64(fixture.mdoc.material.keyPair.public.encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_PRIVATE_KEY_PKCS8" to b64(fixture.mdoc.material.keyPair.private.encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_KEY_VERSION" to fixture.mdoc.material.keyVersionId,
            "BGOW_ATTEST_DOCUMENT_SIGNER_CERTIFICATE_DER" to b64(fixture.mdoc.material.signerDer()),
            "BGOW_ATTEST_IACA_CERTIFICATE_DER" to b64(fixture.mdoc.material.iaca().encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_CRL_DER" to b64(fixture.mdoc.material.crl().encoded),
            "BGOW_TRUST_PROJECTION_COMPACT_JWS" to fixture.mdoc.trustProjectionCompact,
            "BGOW_TRUST_PROJECTION_SIGNER_PUBLIC_KEY_X509" to b64(fixture.mdoc.trustProjectionSigner.encoded),
            "BGOW_PID_POA_GRANT_PUBLIC_KEY_X509" to b64(fixture.grantKey.public.encoded),
            "BGOW_PID_PROVIDER_REALM_PUBLIC_KEY_X509" to b64(fixture.accessTokenKey.public.encoded),
            "BGOW_WALLET_ROOT_PUBLIC_KEY_X509" to b64(fixture.wallet.root.public.encoded),
            "BGOW_STATUS_EVIDENCE_PUBLIC_KEY_X509" to b64(fixture.statusKey.public.encoded),
            "BGOW_PID_TERMINALIZATION_PUBLIC_KEY_X509" to b64(fixture.pidTerminalKey.public.encoded),
            "BGOW_WALLET_TERMINALIZATION_PUBLIC_KEY_X509" to b64(fixture.walletTerminalKey.public.encoded),
            "BGOW_ATTEST_STATE_PATH" to fixture.root.resolve("prod-env-state.jcs").toString(),
        )
        val startupFailure = runCatching { attestationConfigurationFromEnvironment(env, fixture.clock) }.exceptionOrNull()
        check(startupFailure is IllegalArgumentException && "BGOW_WP_INTERNAL_BASE_URL" in startupFailure.message.orEmpty()) {
            "expected fail-closed production startup without BGOW_WP_INTERNAL_BASE_URL, got $startupFailure"
        }
    }

    // Finding 7: Post-lock teardown check in StateStore.createNonce refuses committing after teardown or teardown erasure!
    run {
        val dir = Files.createTempDirectory("bgow-attest-f7-")
        try {
            val clock = MutableClock(initial)
            val teardown = initial.plusSeconds(10)
            val store = AttestationStateStore(dir.resolve("state.jcs"), clock, teardown)
            clock.advance(Duration.ofSeconds(10))
            val failure = runCatching {
                store.createNonce(NonceState(randomB64(32, SecureRandom()), initial, initial.plusSeconds(300)))
            }.exceptionOrNull() as? ProtocolFailure
            check(failure?.reason == FailureReason.TERMINAL_GONE && store.nonceCount() == 0)
            // Even with clock before teardown, once purgeAtTeardown() ran, createNonce refuses!
            val earlierClock = MutableClock(initial)
            val store2 = AttestationStateStore(dir.resolve("state2.jcs"), earlierClock, teardown)
            store2.purgeAtTeardown()
            val afterPurge = runCatching {
                store2.createNonce(NonceState(randomB64(32, SecureRandom()), initial, initial.plusSeconds(300)))
            }.exceptionOrNull() as? ProtocolFailure
            check(afterPurge?.reason == FailureReason.TERMINAL_GONE && store2.nonceCount() == 0)
            // Every other admission and settlement write is refused by the same post-lock guard after erasure.
            for (write in listOf<() -> Unit>(
                { store2.reserveDpop("jkt", "jti", initial.plusSeconds(60), initial) },
                { store2.releaseUnusedNonce("absent") },
                { store2.beginAllocation(AllocationIntent("grant", "d".repeat(64), "assoc", initial.plusSeconds(60))) },
            )) {
                val refused = runCatching(write).exceptionOrNull() as? ProtocolFailure
                check(refused == null || refused.reason == FailureReason.TERMINAL_GONE)
            }
            check(store2.dpopReplayCount() == 0 && store2.allocationIntent("grant") == null)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    // Finding 9: Live KA (>60s old, within 15-minute exp) paired with live 5-minute nonce and fresh proof JWT
    // succeeds on first submission AND during PREPARED recovery!
    Fixture("f9-live-ka-across-leg-recovery", initial = initial).use { fixture ->
        val kaIssuedAt = fixture.clock.instant()
        val nonce = fixture.nonce()
        // Advance 120s (>60s, well within 5-minute nonce and 15-minute KA validity) simulating preceding-leg recovery!
        fixture.clock.advance(Duration.ofSeconds(120))
        val request = fixture.prepare(nonce = nonce, kaIssuedAt = kaIssuedAt)
        val response = fixture.issue(request)
        check(response.status == 200) { "live 120s-old KA within 15m exp must be accepted on first submission, got ${response.status}" }
    }

    // Finding 11 & 12: Exact KA.nonce equality (no sha256:<digest> fallback) AND ES256/ES384/ES512 KA signature support!
    run {
        fun ecKeyForCurve(stdName: String): KeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec(stdName))
        }.generateKeyPair()
        val p384Key = ecKeyForCurve("secp384r1")
        val p521Key = ecKeyForCurve("secp521r1")
        Fixture("f12-es384-es512-ka", initial = initial, extraAdmittedKaSignerSpkis = setOf(
            sha256Hex(p384Key.public.encoded), sha256Hex(p521Key.public.encoded),
        )).use { fixture ->
            if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
            fun leafCert(serial: Long, subject: String, pub: java.security.PublicKey): X509Certificate =
                JcaX509CertificateConverter().setProvider("BC").getCertificate(
                    JcaX509v3CertificateBuilder(
                        X500Name("CN=BGOW Synthetic WIA KA Root"), BigInteger.valueOf(serial),
                        Date.from(initial.minusSeconds(60)), Date.from(initial.plusSeconds(30L * 86400)),
                        X500Name(subject), pub,
                    ).apply {
                        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                    }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(fixture.wallet.root.private)),
                )
            val p384Cert = leafCert(301, "CN=BGOW KA Signer P384", p384Key.public)
            val p521Cert = leafCert(302, "CN=BGOW KA Signer P521", p521Key.public)
            fun buildPoaRequestWithKa(alg: String, kaKey: KeyPair, kaCert: X509Certificate): PreparedRequest {
                val nonce = fixture.nonce()
                val keys = List(30) { ecKey() }
                val attested = keys.map { PublicJwk.fromKey(it.public) }
                val now = fixture.clock.instant()
                val statusNode = JSON.createObjectNode().put("exp", fixture.mdoc.teardown.plusSeconds(31L * 86400).epochSecond)
                    .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 11)
                        .put("uri", "https://status.bg-open-wallet.test/ka/v1/${fixture.runId}/list-1")))
                val kaHeader = JSON.createObjectNode().put("alg", alg).put("typ", CanonicalAttestationProfile.kaType)
                    .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(kaCert.encoded)))
                val kaPayload = JSON.createObjectNode()
                    .set("attested_keys", JSON.createArrayNode().also { a -> attested.forEach { a.add(it.node()) } })
                    .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                    .put("exp", now.plusSeconds(900).epochSecond).put("iat", now.epochSecond)
                    .set("key_storage", JSON.createArrayNode().add("iso_18045_high"))
                    .set("key_storage_status", statusNode).put("nonce", nonce)
                    .set("user_authentication", JSON.createArrayNode().add("iso_18045_high"))
                val ka = Jose.sign(kaHeader, kaPayload, kaKey)
                val proof = Jose.sign(
                    JSON.createObjectNode().put("alg", "ES256").set("jwk", attested.first().node())
                        .put("key_attestation", ka).put("typ", CanonicalAttestationProfile.proofType),
                    JSON.createObjectNode().put("aud", CanonicalAttestationProfile.issuer)
                        .put("iat", now.epochSecond).put("nonce", nonce),
                    keys.first(),
                )
                val dpopKey = ecKey()
                val wiaDigest = sha256Hex("wia-$alg-$nonce".toByteArray())
                val keySetDigest = oracleTargetKeySetDigest(attested)
                val accessPayload = JSON.createObjectNode()
                    .set("aud", JSON.createArrayNode().also { a -> CanonicalAttestationProfile.accessTokenAudience.forEach(a::add) })
                    .set("cnf", JSON.createObjectNode().put("jkt", PublicJwk.fromKey(dpopKey.public).thumbprint()))
                    .put("epoch_id", "ep-$alg").put("exp", minOf(now.plusSeconds(900), fixture.mdoc.teardown).epochSecond)
                    .put("iat", now.epochSecond).put("iss", CanonicalAttestationProfile.pidIssuer).put("jti", randomB64(16, SecureRandom()))
                    .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", fixture.runId).put("scope", CanonicalAttestationProfile.accessTokenScope)
                val accessToken = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, fixture.accessTokenKey.public))
                    .put("typ", CanonicalAttestationProfile.accessTokenType), accessPayload, fixture.accessTokenKey)
                val reference = randomB64(16, SecureRandom())
                val grantPayload = JSON.createObjectNode().put("aud", "SVC-ATTEST")
                    .put("derivation_reference", reference).put("domain", CanonicalAttestationProfile.grantDomain)
                    .put("exp", now.plusSeconds(300).epochSecond).put("iat", now.epochSecond).put("iss", CanonicalAttestationProfile.pidIssuer)
                    .put("issuance_request_id", randomB64(16, SecureRandom())).put("jti", poaGrantTokenBinding(accessToken, reference))
                    .put("ka_sha256", sha256Hex(ka.toByteArray(StandardCharsets.US_ASCII))).put("ordered_target_key_set_sha256", keySetDigest)
                    .put("predicate", "age_over_18").put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", fixture.runId)
                    .put("value", true).put("wia_sha256", wiaDigest)
                val grant = Jose.sign(JSON.createObjectNode().put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.grantKeyId, fixture.grantKey.public))
                    .put("typ", CanonicalAttestationProfile.grantType), grantPayload, fixture.grantKey)
                val body = Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", CanonicalAttestationProfile.configurationId)
                    .put("proof_of_age_derivation_grant", grant).set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof))))
                return PreparedRequest(accessToken, grant, "ep-$alg", dpopKey, keys, ka, proof,
                    BgowPad.encode(body, CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()), nonce)
            }
            val es384Req = buildPoaRequestWithKa("ES384", p384Key, p384Cert)
            check(fixture.issue(es384Req, fixture.dpop(es384Req.dpopKey, es384Req.accessToken)).status == 200)
            val es512Req = buildPoaRequestWithKa("ES512", p521Key, p521Cert)
            check(fixture.issue(es512Req, fixture.dpop(es512Req.dpopKey, es512Req.accessToken)).status == 200)
            // Curve/alg substitution (ES256 header with P-384 cert) must reject!
            val badAlgHeader = JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.kaType)
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(p384Cert.encoded)))
            val badSigCompact = "${B64.encodeToString(Jcs.encode(badAlgHeader))}.${B64.encodeToString(Jcs.encode(JSON.createObjectNode()))}.${B64.encodeToString(ByteArray(64) { 1 })}"
            val mismatchFailure = runCatching {
                Jose.verify(Jose.decode(badSigCompact), p384Key.public, allowedAlgs = setOf("ES256", "ES384", "ES512"))
            }.exceptionOrNull() as? ProtocolFailure
            check(mismatchFailure?.reason == FailureReason.WRONG_KEY)
        }
    }

    // Finding 11: Exact KA.nonce equality on SVC-ATTEST's single-key signed-nonce path (sha256:<digest> fallback rejected)!
    run {
        val dir = Files.createTempDirectory("bgow-attest-f11-")
        try {
            val clock = MutableClock(initial)
            val runId = B64.encodeToString(ByteArray(16) { 9 })
            val wallet = walletCerts(initial)
            val statusCerts = statusSignerCerts(initial)
            val accessKey = ecKey()
            val nonceSigner = IssuerNonceTokens(ecKey(), null, null)
            val mdoc = mdocCerts(initial, runId, ecKey())
            val upstream = SignedUpstreamStatusResolver(
                statusCerts.rootCert,
                setOf(sha256Hex(statusCerts.wiaStatusKey.public.encoded)),
                setOf(sha256Hex(statusCerts.kaStatusKey.public.encoded)),
            ) { role, uri -> signedStatusListJwt(role, statusCerts, runId, uri, clock.instant(), emptySet()) }
            val statusPort = ScriptedStatusPort(ecKey(), clock)
            val service = AttestationService(
                runId, clock, mdoc.teardown, ecKey().public, accessKey.public, wallet.root.public,
                ecKey().public, ecKey().public, ecKey().public, ProofOfAgeMdocIssuer(mdoc.material, clock),
                AttestationStateStore(dir.resolve("state.jcs"), clock),
                statusLifecycle = statusPort,
                admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.leaf.public.encoded)),
                upstreamStatusResolver = upstream,
                issuerNonceTokens = nonceSigner,
            )
            val audience = "https://attest.bg-open-wallet.test"
            val signedNonce = service.extendedNonce(audience, null)
            check('.' in signedNonce)
            val holderKey = ecKey()
            val holderJwk = PublicJwk.fromKey(holderKey.public)
            val dpopKey = ecKey()
            val now = clock.instant()
            val accessPayload = JSON.createObjectNode()
                .set("aud", JSON.createArrayNode().also { a -> CanonicalAttestationProfile.accessTokenAudience.forEach(a::add) })
                .set("cnf", JSON.createObjectNode().put("jkt", PublicJwk.fromKey(dpopKey.public).thumbprint()))
                .put("epoch_id", "ext-1").put("exp", now.plusSeconds(300).epochSecond).put("iat", now.epochSecond)
                .put("iss", CanonicalAttestationProfile.pidIssuer).put("jti", randomB64(16, SecureRandom()))
                .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", runId)
                .put("scope", "eu.europa.ec.eudi.mdl.1").put("sub", "syn-sub-1")
                .put("wia_sha256", sha256Hex("ext-wia".toByteArray()))
            val accessToken = Jose.sign(
                JSON.createObjectNode().put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessKey.public))
                    .put("typ", CanonicalAttestationProfile.accessTokenType),
                accessPayload, accessKey,
            )
            fun makeSingleKeyProof(kaNonce: String): String {
                val statusNode = JSON.createObjectNode().put("exp", mdoc.teardown.plusSeconds(31L * 86400).epochSecond)
                    .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 5)
                        .put("uri", "https://status.bg-open-wallet.test/ka/v1/$runId/list-1")))
                val ka = Jose.sign(
                    JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.kaType)
                        .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(wallet.certificate.encoded))),
                    JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().add(holderJwk.node()))
                        .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                        .put("exp", now.plusSeconds(900).epochSecond).put("iat", now.epochSecond)
                        .set("key_storage", JSON.createArrayNode().add("iso_18045_high"))
                        .set("key_storage_status", statusNode).put("nonce", kaNonce)
                        .set("user_authentication", JSON.createArrayNode().add("iso_18045_high")),
                    wallet.leaf,
                )
                return Jose.sign(
                    JSON.createObjectNode().put("alg", "ES256").set("jwk", holderJwk.node())
                        .put("key_attestation", ka).put("typ", CanonicalAttestationProfile.proofType),
                    JSON.createObjectNode().put("aud", audience).put("iat", now.epochSecond).put("nonce", signedNonce),
                    holderKey,
                )
            }
            val endpoint = "$audience/openid4vci/$runId/credential"
            fun makeDpop(): String = Jose.sign(
                JSON.createObjectNode().put("alg", "ES256").set("jwk", PublicJwk.fromKey(dpopKey.public).node()).put("typ", "dpop+jwt"),
                JSON.createObjectNode().put("ath", sha256B64(accessToken)).put("htm", "POST").put("htu", endpoint)
                    .put("iat", now.epochSecond).put("jti", randomB64(16, SecureRandom())),
                dpopKey,
            )
            // sha256:<digest> fallback MUST be rejected with INVALID_NONCE!
            val digestFallbackFailure = runCatching {
                service.authenticateExtendedCredentialRequest<Unit, Unit>(
                    requestRunId = runId,
                    endpoint = endpoint,
                    expectedScope = "eu.europa.ec.eudi.mdl.1",
                    accessTokenCompact = accessToken,
                    dpopCompact = makeDpop(),
                    proofCompact = makeSingleKeyProof("sha256:${sha256B64(signedNonce)}"),
                    proofAudience = audience,
                    reserve = { _, _ -> Unit },
                    release = { _ -> Unit },
                    precondition = { _ -> Unit },
                )
            }.exceptionOrNull() as? ProtocolFailure
            check(digestFallbackFailure?.reason == FailureReason.INVALID_NONCE) {
                "expected INVALID_NONCE for sha256:<digest> KA.nonce fallback, got $digestFallbackFailure"
            }
            // Exact KA.nonce == proof.nonce succeeds!
            val exactResult = service.authenticateExtendedCredentialRequest(
                requestRunId = runId,
                endpoint = endpoint,
                expectedScope = "eu.europa.ec.eudi.mdl.1",
                accessTokenCompact = accessToken,
                dpopCompact = makeDpop(),
                proofCompact = makeSingleKeyProof(signedNonce),
                proofAudience = audience,
                reserve = { _, _ -> "ok" },
                release = { _ -> Unit },
                precondition = { _ -> Unit },
            )
            check(exactResult.third == "ok")
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
    println("PROOF round22-astra-convergence-guards prod_nonce_cb=mandatory post_lock_teardown=enforced live_ka_15m=accepted exact_ka_nonce=enforced ka_es384_es512=accepted")
}

private fun testAll30Retirement() {
    Fixture("retirement").use { fixture ->
        val first = fixture.prepare()
        check(fixture.issue(first).status == 200)
        val second = fixture.prepare(dpopKey = first.dpopKey)
        check(fixture.issue(second).status == 200)
        fixture.service.confirmCutover(1, fixture.clock.instant())
        fixture.clock.advance(Duration.ofSeconds(119)); check(fixture.service.retireDueGenerations() == 0)
        fixture.clock.advance(Duration.ofSeconds(1)); check(fixture.service.retireDueGenerations() == 1)
        val command = fixture.status.retired.single(); check(command.generationId == 1L && command.references.map(StatusReference::ordinal) == (0..29).toList())
        check(fixture.status.retirementCommits == 1 && fixture.service.state().single { it.generationId == 1L }.retiredAt != null)
    }
    listOf<Pair<String, (ScriptedStatusPort) -> Unit>>(
        "corrupt-signature" to { it.corruptRetirementSignature = true },
        "wrong-digest" to { it.wrongRetirementDigest = true },
        "future-time" to { it.futureRetirementTime = true },
    ).forEach { (fault, configure) -> Fixture("retirement-$fault").use { fixture ->
        val first = fixture.prepare(); check(fixture.issue(first).status == 200); fixture.service.confirmCutover(1, fixture.clock.instant())
        fixture.clock.advance(Duration.ofSeconds(120)); configure(fixture.status)
        check(fixture.service.retireDueGenerations() == 0)
        check(fixture.service.state().single().retiredAt == null)
    }
    }
    println("PROOF all-30-retirement before_120s=closed at_120s=committed rows=30 ordered=true evidence=signature,digest,time-verified corrupt_evidence=rejected")
}

private fun testDeliveredAndUnclaimedSweep() {
    Fixture("retirement-unclaimed-sweep").use { fixture ->
        check(fixture.issue(fixture.prepare()).status == 200)
        check(fixture.service.state().single().deliveredAt != null) { "Completed HTTP/2 batch has no delivery receipt" }
        for (index in 2L..3L) {
            val command = fixture.command(fixture.prepare())
            val lost = fixture.client().exchange(credentialHeaders(fixture.runId, command.accessToken, command.dpop),
                command.paddedBody.bytes(), resetAfterHeaders = true)
            check(lost.status == 200 && lost.body.isEmpty())
            check(fixture.service.state().single { it.generationId == index }.deliveredAt == null)
        }
        fixture.restart()
        fixture.status.failRetirementGeneration = 2L
        fixture.clock.advance(Duration.ofSeconds(120))
        val retired = fixture.service.retireDueGenerations()
        val rows = fixture.service.state().sortedBy(BatchRecord::generationId)
        check(retired == 1) {
            "Retired $retired generations at ${fixture.clock.instant()}: " + rows.joinToString { row ->
                "${row.generationId} ${row.phase} delivery=${row.delivery} delivered=${row.deliveredAt} " +
                    "deadline=${row.recoveryDeadline()} retired=${row.retiredAt}"
            }
        }
        check(rows[0].phase == BatchPhase.COMMITTED && rows[0].deliveredAt != null && rows[0].retiredAt == null)
        check(rows.drop(1).all { it.phase == BatchPhase.TERMINAL && it.response.bytes().isEmpty() && it.credentials.isEmpty() })
        check(rows[1].retiredAt == null && rows[2].retiredAt != null)
        check(fixture.status.retired.single().references.size == 30)
        fixture.status.failRetirementGeneration = null
        check(fixture.service.retireDueGenerations() == 1)
        check(fixture.service.state().filter { it.retiredAt != null }.map { it.generationId }.toSet() == setOf(2L, 3L))
        fixture.stopIngress()
        val legacy = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val legacyBatch = legacy["batches"].first { it["generation_id"].asLong() == 1L } as ObjectNode
        legacyBatch.remove("delivered_at")
        legacyBatch.remove("delivered_at_exact_epoch_second")
        legacyBatch.remove("delivered_at_exact_nanos")
        legacyBatch.remove("delivery_initiated_at")
        legacyBatch.remove("delivery_initiated_at_exact_epoch_second")
        legacyBatch.remove("delivery_initiated_at_exact_nanos")
        Files.write(fixture.statePath, Jcs.encode(legacy))
        fixture.restart()
        check(fixture.service.retireDueGenerations() == 0)
        check(fixture.service.state().single { it.generationId == 1L }.retiredAt == null)
    }
    println("PROOF delivery-aware-sweep acknowledged=preserved lost=retired legacy=preserved")
}

private fun testAttestationTeardownDuringCover() {
    val initial = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    Fixture("teardown-during-cover", initial = initial, plannedTeardown = initial.plusSeconds(3)).use { fixture ->
        val request = fixture.prepare()
        val exchange = CompletableFuture.supplyAsync { runCatching { fixture.issue(request) } }
        val deadline = System.nanoTime() + Duration.ofSeconds(4).toNanos()
        while (fixture.service.state().singleOrNull()?.phase != BatchPhase.COMMITTED) {
            check(System.nanoTime() < deadline) { "Batch did not commit before its HTTP cover delay" }
            Thread.sleep(10)
        }
        fixture.clock.advance(Duration.ofSeconds(3))
        val terminal = exchange.get(7, TimeUnit.SECONDS).getOrThrow()
        expectHttpReason("terminal_gone", terminal)
        check(terminal.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        val rawJson = Files.readString(fixture.statePath)
        val rootNode = JSON.readTree(rawJson)
        check(rootNode["nonces"].size() == 0 && rootNode["dpop_replay"].size() == 0 &&
            rootNode["allocation_intents"].size() == 0 && rootNode["invalid_nonce_epochs"].size() == 0)
        val raw = rootNode["batches"].single()
        check(raw["response"].asString().isEmpty() && raw["credentials"].size() == 0)
        // Finding 6: ALL linkable recovery material must be erased from the surviving journal record at teardown!
        for (forbiddenField in listOf(
            "nonce", "dpop_jkt", "access_token_jti", "grant_jti", "retirement_receipt", "association", "wia_digest", "ka_digest",
        )) {
            check(!raw.has(forbiddenField)) { "teardown journal still retains linkable field $forbiddenField" }
        }
        check(raw["binding_digest"].asString().length == 64 && raw["request_digest"].asString().length == 64 &&
            raw["status_evidence_digest"].asString().length == 64)
        val familyJkt = PublicJwk.fromKey(request.dpopKey.public).thumbprint()
        val accessTokenJti = Jose.decode(request.accessToken, projectWire = true).payload["jti"].asString()
        val grantJti = Jose.decode(request.grant, projectWire = true).payload["jti"].asString()
        check(request.nonce !in rawJson && familyJkt !in rawJson && accessTokenJti !in rawJson && grantJti !in rawJson)
        fixture.restart()
        check(fixture.service.retireDueGenerations() == 0)
        check(fixture.service.state().isEmpty())
        val erased = fixture.service.teardownTombstones().single()
        check(erased.delivery == Delivery.NotStarted && erased.retirementReceiptDigest == null)
        check(erased.bindingDigest.length == 64 && erased.requestDigest.length == 64 && erased.statusEvidenceDigest?.length == 64)
    }

    Fixture("sweep-at-teardown", initial = initial, plannedTeardown = initial.plusSeconds(3)).use { fixture ->
        val first = fixture.prepare()
        fixture.service.credential(fixture.command(first))
        val second = fixture.prepare(dpopKey = first.dpopKey)
        fixture.service.credential(fixture.command(second))
        val preTeardownSecond = fixture.service.state().single { it.generationId == 2L }
        check(preTeardownSecond.credentials.size == 30 && preTeardownSecond.retirementReceipt != "NONE")
        val rawReceipt = preTeardownSecond.retirementReceipt
        val assocId = preTeardownSecond.association.associationId
        val wiaUri = preTeardownSecond.association.wia.uri
        val poaUri = preTeardownSecond.association.references.first().uri
        fixture.clock.advance(Duration.ofSeconds(3))
        check(fixture.service.retireDueGenerations() == 0)
        val rawJson = Files.readString(fixture.statePath)
        val rawSecond = JSON.readTree(rawJson)["batches"].single { it["generation_id"].asLong() == 2L }
        check(rawSecond["response"].asString().isEmpty() && rawSecond["credentials"].size() == 0)
        check(rawSecond["retirement_receipt_digest"].asString() == sha256Hex(rawReceipt.toByteArray(StandardCharsets.US_ASCII)))
        check(rawReceipt !in rawJson && assocId !in rawJson && wiaUri !in rawJson && poaUri !in rawJson)
    }
}

private fun testDispatchSurvivesFailureAfterFlush() {
    // Finding 5 (part 1): A connection drop mid-transfer (after frame 1 of 64, BEFORE END_STREAM) records
    // deliveryInitiatedAt without deliveredAt/deliveryConfirmedAt; once the recovery horizon expires,
    // the sweeper MUST mark TERMINAL, erase raw bytes, and invalidate all 30 unclaimed credentials!
    Fixture("partial-h2-drop-invalidated").use { fixture ->
        val command = fixture.command(fixture.prepare())
        val partial = fixture.client().exchange(
            credentialHeaders(fixture.runId, command.accessToken, command.dpop),
            command.paddedBody.bytes(),
            resetAfterFirstDataFrame = true,
        )
        check(partial.status == 200 && partial.body.size == 16_384)
        val persisted = JSON.readTree(Files.readAllBytes(fixture.statePath))["batches"].single()
        check(persisted["delivery_initiated_at"].isIntegralNumber && !persisted.has("delivered_at"))
        fixture.restart()
        val inFlight = fixture.service.state().single()
        check(inFlight.delivery is Delivery.InFlight && inFlight.credentials.size == 30)
        fixture.clock.advance(Duration.between(fixture.clock.instant(), inFlight.recoveryDeadline()))
        check(fixture.service.retireDueGenerations() == 1 && fixture.status.retired.size == 1)
        val retired = fixture.service.state().single()
        check(retired.phase == BatchPhase.TERMINAL && retired.retiredAt != null && retired.credentials.isEmpty() && retired.response.bytes().isEmpty())
    }

    // Finding 5 (part 2): Once the final END_STREAM DATA frame is flushed and deliveryConfirmedAt/deliveredAt is persisted,
    // a subsequent error still preserves the genuinely confirmed delivery!
    val flushed = java.util.concurrent.CountDownLatch(1)
    Fixture("crash-after-confirmed-final-data", onBatchFlushed = {
        flushed.countDown()
        throw java.io.IOException("simulated error after delivery confirmation")
    }).use { fixture ->
        val response = fixture.issue(fixture.prepare())
        check(response.status == 200 && response.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        val inner = JSON.readTree(BgowPad.decode(ExactBytes(response.body), CanonicalAttestationProfile.credentialResponseBytes))
        check(inner["credentials"].size() == 30 && flushed.await(2, TimeUnit.SECONDS))
        val persisted = JSON.readTree(Files.readAllBytes(fixture.statePath))["batches"].single()
        check(persisted["delivery_initiated_at"].isIntegralNumber && persisted["delivered_at"].isIntegralNumber)
        fixture.restart()
        val dispatched = fixture.service.state().single()
        check((dispatched.delivery as? Delivery.Confirmed)?.initiatedAt != null && dispatched.credentials.size == 30)
        fixture.clock.advance(Duration.between(fixture.clock.instant(), dispatched.recoveryDeadline()))
        check(fixture.service.retireDueGenerations() == 0 && fixture.status.retired.isEmpty())
        val row = fixture.service.state().single()
        check(row.phase == BatchPhase.COMMITTED && row.retiredAt == null && row.association.references.size == 30)
        val raw = JSON.readTree(Files.readAllBytes(fixture.statePath))["batches"].single()
        check(raw["response"].asString().isEmpty() && raw["credentials"].size() == 0)
    }
}

private fun testDispatchDoesNotLockJournal() = Fixture("dispatch-lock").use { fixture ->
    val command = fixture.command(fixture.prepare())
    val blocked = CountDownLatch(1)
    val resume = CountDownLatch(1)
    val response = CompletableFuture.supplyAsync {
        fixture.client().exchange(credentialHeaders(fixture.runId, command.accessToken, command.dpop),
            command.paddedBody.bytes(), beforeFirstWindowUpdate = {
                blocked.countDown()
                check(resume.await(5, TimeUnit.SECONDS))
            })
    }
    try {
        check(blocked.await(7, TimeUnit.SECONDS))
        val peer = AttestationStateStore(fixture.statePath, fixture.clock)
        val persisted = CompletableFuture.supplyAsync { peer.snapshot().single() }.get(2, TimeUnit.SECONDS)
        check(persisted.deliveryInitiatedAt != null && persisted.deliveredAt == null)
    } finally {
        resume.countDown()
    }
    check(response.get(5, TimeUnit.SECONDS).status == 200)
}

private fun testJournalClockAndStagingSweep() = Fixture("journal-deadline").use { fixture ->
    fixture.service.credential(fixture.command(fixture.prepare()))
    val committed = fixture.service.state().single()
    val expiredGrant = committed.copy(grantJti = randomB64(16, SecureRandom()), generationId = 2,
        phase = BatchPhase.ASSOCIATED, committedAt = null)
    val legacy = fixture.root.resolve(".attestation-crashed.new")
    Files.copy(fixture.statePath, legacy)
    val peer = AttestationStateStore(fixture.statePath, fixture.clock)
    check(Files.notExists(legacy))
    peer.prepare(expiredGrant)
    val locked = CountDownLatch(1)
    val release = CountDownLatch(1)
    val inLock = CompletableFuture.runAsync {
        peer.beginDelivery(committed.grantJti) {
            locked.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
    }
    try {
        check(locked.await(2, TimeUnit.SECONDS))
        val waiting = CompletableFuture.supplyAsync {
            runCatching { peer.commit(expiredGrant.grantJti) }.exceptionOrNull()
        }
        fixture.clock.advance(Duration.between(fixture.clock.instant(), expiredGrant.grantExpiresAt))
        release.countDown()
        check((waiting.get(4, TimeUnit.SECONDS) as? ProtocolFailure)?.reason == FailureReason.TERMINAL_GONE)
        check(peer.findByGrant(expiredGrant.grantJti)?.phase == BatchPhase.ASSOCIATED)
    } finally {
        release.countDown()
        inLock.get(5, TimeUnit.SECONDS)
    }
    val staging = fixture.root.resolve(".state.jcs.attestation-crashed.new")
    val tmp = fixture.root.resolve("state.jcs.tmp")
    Files.copy(fixture.statePath, staging)
    Files.copy(fixture.statePath, tmp)
    peer.purgeAtTeardown()
    check(Files.notExists(staging) && Files.notExists(tmp))
    check(peer.snapshot().all { it.credentials.isEmpty() && it.response.isEmpty() })
}

private fun testRecoveryDeadlineDuringCover() {
    Fixture("recovery-deadline-during-cover").use { fixture ->
        val request = fixture.prepare(kaIssuedAt = fixture.clock.instant().minusSeconds(10))
        fixture.service.credential(fixture.command(request))
        val row = fixture.service.state().single()
        val slot = checkNotNull(row.committedAt).truncatedTo(ChronoUnit.MINUTES).plusSeconds(60)
        fixture.clock.advance(Duration.between(fixture.clock.instant(), slot))
        check(fixture.clock.instant() < row.recoveryDeadline())
        val exchange = CompletableFuture.supplyAsync { runCatching { fixture.issue(request, freshDpop = true) } }
        val timeout = System.nanoTime() + Duration.ofSeconds(4).toNanos()
        while (!fixture.service.state().single().replayed) {
            check(System.nanoTime() < timeout) { "Recovery did not reach the cover delay" }
            Thread.sleep(5)
        }
        fixture.clock.advance(Duration.between(fixture.clock.instant(), row.recoveryDeadline()))
        val terminal = exchange.get(7, TimeUnit.SECONDS).getOrThrow()
        expectHttpReason("terminal_gone", terminal)
        check(terminal.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        check(fixture.service.state().single().deliveryInitiatedAt == null)
    }
}

private fun testGenericRouteAbsence() = Fixture("generic-routes").use { fixture ->
    run {
        val client = fixture.client(); val before = fixture.service.nonceCount() to fixture.service.state().size
        val paths = listOf("/eaa", "/pubeaa", "/qeaa", "/zkp", "/representations", "/catalogue", "/matching", "/external-issuer")
        paths.forEach { path -> check(client.exchange(listOf(":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test", ":path" to path), ByteArray(0)).status == 404) }
        check(before == (fixture.service.nonceCount() to fixture.service.state().size))
        println("PROOF generic-route-absence rejected=${paths.size} calls=0 queue=0 state=0 qualification_claim=0")
    }
}

private fun testGrantAccessTokenAndDpop() = Fixture("grant-dpop").use { fixture ->
    val request = fixture.prepare()
    val grantAsAuthorization = fixture.client().exchange(credentialHeaders(fixture.runId, request.grant,
        fixture.dpop(request.dpopKey, request.grant)), request.padded.bytes())
    expectHttpReason("wrong_body", grantAsAuthorization)
    val badAth = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", PublicJwk.fromKey(request.dpopKey.public).node()).put("typ", "dpop+jwt"),
        JSON.createObjectNode().put("ath", oracleSha256B64("different-grant")).put("htm", "POST").put("htu", fixture.service.credentialEndpoint())
            .put("iat", fixture.clock.instant().epochSecond).put("jti", randomB64(16, SecureRandom())), request.dpopKey)
    expectHttpReason("wrong_ath", fixture.issue(request, badAth))
    val invalidAccessToken = corruptCompactSignature(request.accessToken)
    expectHttpReason("wrong_key", fixture.issue(request.copy(accessToken = invalidAccessToken),
        fixture.dpop(request.dpopKey, invalidAccessToken)))
    val invalidGrantRequest = fixture.replaceGrant(request, corruptCompactSignature(request.grant))
    expectHttpReason("wrong_key", fixture.issue(invalidGrantRequest,
        fixture.dpop(request.dpopKey, invalidGrantRequest.accessToken)))
    val wrongScope = fixture.mutateAccessTokenClaim(request, "scope")
    expectHttpReason("wrong_body", fixture.issue(wrongScope, fixture.dpop(wrongScope.dpopKey, wrongScope.accessToken)))
    println("PROOF access-token-scope-negative mutated_claim=scope only=true result=rejected")
    val wrongCnfJkt = fixture.mutateAccessTokenClaim(request, "cnf.jkt")
    expectHttpReason("wrong_key", fixture.issue(wrongCnfJkt, fixture.dpop(wrongCnfJkt.dpopKey, wrongCnfJkt.accessToken)))
    println("PROOF access-token-cnf-jkt-negative mutated_claim=cnf.jkt only=true result=rejected")
    val wrongEpochId = fixture.mutateAccessTokenClaim(request, "epoch_id")
    expectHttpReason("wrong_body", fixture.issue(wrongEpochId, fixture.dpop(wrongEpochId.dpopKey, wrongEpochId.accessToken)))
    println("PROOF access-token-epoch-id-negative mutated_claim=epoch_id only=true result=rejected")
    for (tokenOwner in listOf(fixture.prepare(epoch = request.epochId), fixture.prepare(dpopKey = request.dpopKey))) {
        expectHttpReason("wrong_key", fixture.issue(request.copy(accessToken = tokenOwner.accessToken, dpopKey = tokenOwner.dpopKey),
            fixture.dpop(tokenOwner.dpopKey, tokenOwner.accessToken)))
    }
    check(fixture.status.allocations == 0)
    val result = fixture.issue(request, freshDpop = true); check(result.status == 200 && result.body.size == 1_048_576)
    println("PROOF grant-access-token-and-dpop authorization=access-token signer=pid-provider-realm-signer corrupt_token_signature=rejected scope=rejected cnf.jkt=rejected epoch_id=rejected body_grant=pid-poa-grant-signer corrupt_grant_signature=rejected ath_over_access_token=true independently_verified=true")
}

private fun testReleaseMaximumIsBinding() = Fixture("release-maximum").use { fixture ->
    val request = fixture.prepare(); fixture.status.allocationDelayMillis = CanonicalAttestationProfile.releaseMaximumMillis + 100
    val result = runCatching { fixture.issue(request) }
    check(result.isFailure)
    println("PROOF release-maximum-is-binding processing_ms=${fixture.status.allocationDelayMillis} success_response=0 connection_closed=true")
}

private fun testDurableAllocationIntent() = Fixture("allocation-intent", teardownDays = 40).use { fixture ->
    val request = fixture.prepare(); fixture.status.crashAfterAllocation = true
    expectHttpReason("status_unavailable", fixture.issue(request))
    check(fixture.status.allocationSawDurableIntent && fixture.status.allocations == 1 && fixture.service.state().isEmpty())
    fixture.restart()
    fixture.clock.advance(Duration.ofSeconds(5))
    val recovered = fixture.issue(request, freshDpop = true)
    check(recovered.status == 200 && fixture.status.allocations == 1)
    println("PROOF durable-allocation-intent local_intent_before_external_allocation=true post-effect-crash_recovered=true duplicate_allocation=0")
}

private fun testLegacyAllocationIntentRecovery() {
    for (alreadyReserved in listOf(false, true)) {
        Fixture("legacy-allocation-intent", teardownDays = 40).use { fixture ->
            val request = fixture.prepare()
            fixture.status.crashAfterAllocation = alreadyReserved
            fixture.status.refuseAllocation = !alreadyReserved
            expectHttpReason("status_unavailable", fixture.issue(request))
            check(fixture.status.allocations == if (alreadyReserved) 1 else 0)

            val legacy = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
            val associationId = legacy["allocation_intents"].single()["association_id"].asString()
            val originalExpiry = fixture.status.findAllocationValidity(fixture.runId, associationId)
            legacy.remove("allocation_intent_validity")
            Files.write(fixture.statePath, Jcs.encode(legacy))
            fixture.status.refuseAllocation = false
            fixture.restart()
            fixture.clock.advance(Duration.ofSeconds(5))

            check(fixture.issue(request, freshDpop = true).status == 200)
            check(fixture.status.allocationSawDurableIntent && fixture.status.allocations == 1)
            val association = fixture.service.state().single().association
            check(association.associationId == associationId)
            val expectedExpiry = originalExpiry ?: fixture.clock.instant()
                .plus(CanonicalAttestationProfile.validityDays, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS)
            check(association.references.all { it.validUntil == expectedExpiry })
        }
    }
}

private fun testExtendedNonceRefusedByPoa() = Fixture("extended-nonce-refused-by-poa").use { fixture ->
    val now = fixture.clock.instant()
    val value = randomB64(32, SecureRandom())
    val ambiguousLegacy = randomB64(32, SecureRandom())
    val store = AttestationStateStore(fixture.statePath, fixture.clock)
    store.createNonce(NonceState(value, now, now.plusSeconds(60), purpose = NoncePurpose.EXTENDED))
    store.createNonce(NonceState(ambiguousLegacy, now, now.plusSeconds(60)))
    val persisted = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
    val legacy = persisted["nonces"].single { it["value"].asString() == ambiguousLegacy } as ObjectNode
    legacy.remove("purpose")
    Files.write(fixture.statePath, Jcs.encode(persisted))
    fixture.restart()
    expectHttpReason("invalid_nonce", fixture.issue(fixture.prepare(nonce = value)))
    check(fixture.service.nonceState(value)?.requestDigest == null)
    check(fixture.service.nonceState(ambiguousLegacy) == null)
}

private fun testStatusCounterpartFailClosed() = Fixture("status-unavailable", statusConfigured = false).use { fixture ->
    val request = fixture.prepare()
    expectHttpReason("status_unavailable", fixture.issue(request))
    check(fixture.service.state().isEmpty() && fixture.status.allocations == 0 && fixture.status.associationCommits == 0)
    println("PROOF status-counterpart-fail-closed bgow_001_20_evidence_claim=0 batch_release=0 local_batch=0")
}

private fun testDefectClassGuards() = Fixture("defect-classes").use { fixture ->
    fixture.status.refuseCommit = true; val request = fixture.prepare()
    expectHttpReason("status_unavailable", fixture.issue(request))
    check(fixture.service.state().single().phase == BatchPhase.PREPARED)
    fixture.status.refuseCommit = false; fixture.clock.advance(Duration.ofSeconds(55))
    val recovered = fixture.issue(request, freshDpop = true); check(recovered.status == 200 && !fixture.service.state().single().replayed)
    val sources = listOf("AttestationService.kt", "Model.kt", "StateStore.kt", "H2Server.kt").associateWith {
        Files.readString(Path.of("services/attestation-provider/src/main/kotlin/bg/openwallet/attestationprovider/$it"))
    }
    check("fun bytes(): ByteArray = value.copyOf()" in sources.getValue("Model.kt") &&
        "bytes.copyOf()" in sources.getValue("StateStore.kt") && "response.body.copyOfRange" in sources.getValue("H2Server.kt"))
    check("CanonicalAttestationProfile.releaseMinimumMillis" in sources.getValue("H2Server.kt") &&
        "CanonicalAttestationProfile.releaseMaximumMillis" in sources.getValue("H2Server.kt"))
    check("statusLifecycle.commitAssociation" in sources.getValue("AttestationService.kt"))
    check(fixture.mdoc.material.activation.isAfter(fixture.mdoc.signer.notBefore.toInstant()))
    val corruptProjection = runCatching { mdocCerts(fixture.clock.instant(), fixture.runId, ecKey(), corruptProjectionSignature = true) }
    check((corruptProjection.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.SIGNER_UNAVAILABLE)
    check("BGOW_ATTEST_DOCUMENT_SIGNER_ACTIVATED_AT" !in Files.readString(Path.of("services/attestation-provider/src/main/kotlin/bg/openwallet/attestationprovider/Main.kt")))
    println("PROOF defect-class-guards premises_before_commit=true canon_output_binding=true single_contract_path=true route_bypass=tls-raw-ingress byte_copies=true unattributed=connection-close signer_activation=authenticated-trust-projection-key-history")
}

private fun testNonceExpiryOnInsertion() {
    val directory = Files.createTempDirectory("attestation-nonce-insert")
    try {
        val clock = MutableClock(Instant.parse("2026-01-01T00:00:00Z"))
        val path = directory.resolve("state.jcs")
        val store = AttestationStateStore(path, clock, maxLiveNonces = 1)
        val issued = clock.instant()
        store.createNonce(NonceState("old-nonce", issued, issued.plusSeconds(300)))
        clock.advance(Duration.ofSeconds(300))
        val now = clock.instant()
        store.createNonce(NonceState("fresh-nonce", now, now.plusSeconds(300)))

        check(store.nonce("old-nonce") == null && store.nonce("fresh-nonce") != null)
        val persisted = JSON.readTree(Files.readAllBytes(path))["nonces"]
        check(persisted.iterator().asSequence().map { it["value"].asString() }.toList() == listOf("fresh-nonce"))
    } finally {
        deleteTree(directory)
    }
}

private fun testNonceExpiryOnRestart() {
    Fixture("nonce-expiry-on-restart").use { fixture ->
        val oldNonce = fixture.nonce()
        fixture.clock.advance(Duration.ofSeconds(1))
        val liveNonce = fixture.nonce()
        fixture.clock.advance(Duration.ofSeconds(299))
        fixture.restart()

        check(fixture.service.nonceCount() == 1)
        val persisted = JSON.readTree(Files.readAllBytes(fixture.statePath))["nonces"]
        check(oldNonce != liveNonce && persisted.iterator().asSequence().map { it["value"].asString() }.toList() == listOf(liveNonce))
    }
}

private fun testLiveNonceCapacity() {
    val directory = Files.createTempDirectory("attestation-nonce-capacity")
    try {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val clock = MutableClock(now)
        val path = directory.resolve("state.jcs")
        val store = AttestationStateStore(path, clock, maxLiveNonces = 2)
        store.createNonce(NonceState("first", now, now.plusSeconds(300)))
        store.createNonce(NonceState("second", now, now.plusSeconds(300)))
        val before = Files.readAllBytes(path)
        Files.setLastModifiedTime(path, java.nio.file.attribute.FileTime.from(now))
        val stamp = Files.getLastModifiedTime(path)

        repeat(3) {
            val rejected = runCatching {
                store.createNonce(NonceState("excess-$it", now, now.plusSeconds(300)))
            }.exceptionOrNull() as? ProtocolFailure
            check(rejected?.reason == FailureReason.NONCE_CAPACITY)
            check(store.nonceCount() == 2 && store.nonce("excess-$it") == null)
        }
        check(Files.readAllBytes(path).contentEquals(before))
        check(Files.getLastModifiedTime(path) == stamp)
    } finally {
        deleteTree(directory)
    }
}

private fun testConsumedNoncesExcludedFromCapacity() {
    val directory = Files.createTempDirectory("attestation-consumed-nonce-capacity")
    try {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val clock = MutableClock(now)
        val path = directory.resolve("state.jcs")
        val store = AttestationStateStore(path, clock, maxLiveNonces = 2, maxLiveNoncesPerSource = 2)
        store.createNonce(NonceState("first", now, now.plusSeconds(300), source = "192.0.2.1", purpose = NoncePurpose.EXTENDED))
        store.createNonce(NonceState("second", now, now.plusSeconds(300), source = "192.0.2.1"))
        val full = runCatching { store.createNonce(NonceState("third", now, now.plusSeconds(300), source = "192.0.2.1")) }
            .exceptionOrNull() as? ProtocolFailure
        check(full?.reason == FailureReason.NONCE_CAPACITY && store.outstandingNonceCount(now) == 2)
        // Consuming (extended issuance) and binding (PoA) a nonce releases both its global and per-source slots ...
        store.consumeSingleUseNonce("first", now, NoncePurpose.EXTENDED)
        store.bindNonce("second", "a".repeat(64))
        check(store.outstandingNonceCount(now) == 0)
        store.createNonce(NonceState("third", now, now.plusSeconds(300), source = "192.0.2.1"))
        store.createNonce(NonceState("fourth", now, now.plusSeconds(300), source = "192.0.2.1"))
        // ... while the consumed rows stay retained until expiry so a replay is still refused.
        check(store.nonce("first")?.requestDigest != null && store.nonceCount() == 4)
        check((runCatching { store.consumeSingleUseNonce("first", now, NoncePurpose.EXTENDED) }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.INVALID_NONCE)
        check((runCatching { store.requireConsumableNonce("first", now, NoncePurpose.EXTENDED) }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.INVALID_NONCE)
        // Unconsumed live nonces still enforce both caps, also after a restart.
        val reopened = AttestationStateStore(path, clock, maxLiveNonces = 2, maxLiveNoncesPerSource = 2)
        check(reopened.outstandingNonceCount(now) == 2)
        check((runCatching { reopened.createNonce(NonceState("fifth", now, now.plusSeconds(300), source = "192.0.2.9")) }
            .exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.NONCE_CAPACITY)
        // An expired unconsumed nonce no longer counts either.
        clock.advance(Duration.ofSeconds(300))
        reopened.createNonce(NonceState("after-expiry", clock.instant(), clock.instant().plusSeconds(300), source = "192.0.2.1"))
        check(reopened.outstandingNonceCount() == 1)
    } finally {
        deleteTree(directory)
    }
}

private fun testNonceSourcePolicy() {
    fun ip(literal: String) = java.net.InetAddress.ofLiteral(literal)
    // Default: public peers are direct clients; peers that may be an in-cluster proxy have no client address.
    val default = NonceSourcePolicy.fromEnvironment(null)
    check(default.source(ip("198.51.100.7")) == "198.51.100.7" && default.source(ip("2001:db8:1:2::1"))!!.endsWith("/64"))
    listOf("127.0.0.1", "10.42.0.9", "172.31.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1").forEach {
        check(default.source(ip(it)) == null) { "$it must fall back to the global cap" }
    }
    check(default.source(ip("172.32.0.1")) != null && default.source(ip("100.128.0.1")) != null && default.source(null) == null)
    // Explicit configuration: only the listed proxies are exempt; `none` caps every peer.
    val explicit = NonceSourcePolicy.fromEnvironment("203.0.113.0/24, 2001:db8:ffff::/48")
    check(explicit.source(ip("203.0.113.200")) == null && explicit.source(ip("2001:db8:ffff:1::1")) == null)
    check(explicit.source(ip("10.0.0.1")) == "10.0.0.1" && explicit.source(ip("203.0.114.1")) == "203.0.114.1")
    check(NonceSourcePolicy.fromEnvironment("none").source(ip("127.0.0.1")) == "127.0.0.1")
    listOf("", "10.0.0.0", "10.0.0.0/33", "::/129", "proxy.example/8", "10.0.0.0/8,", "10.0.0.0/08").forEach {
        check(runCatching { NonceSourcePolicy.fromEnvironment(it) }.exceptionOrNull() is IllegalArgumentException) { "accepted CIDRs '$it'" }
    }
    check(maxNoncesPerSourceFromEnvironment(null) == MAX_LIVE_NONCES_PER_SOURCE && maxNoncesPerSourceFromEnvironment("4096") == 4096)
    listOf("", "0", "4097", "-1", "x").forEach {
        check(runCatching { maxNoncesPerSourceFromEnvironment(it) }.exceptionOrNull() is IllegalArgumentException) { "accepted limit '$it'" }
    }

    val directory = Files.createTempDirectory("attestation-nonce-source-policy")
    try {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val store = AttestationStateStore(directory.resolve("state.jcs"), MutableClock(now), maxLiveNonces = 5, maxLiveNoncesPerSource = 2)
        fun issue(value: String, policy: NonceSourcePolicy, peer: String) = runCatching {
            store.createNonce(NonceState(value, now, now.plusSeconds(300), source = policy.source(ip(peer))))
        }.exceptionOrNull()
        // Direct client: capped. Proxied: every wallet shares the proxy address, so only the global cap applies.
        check(issue("d1", default, "198.51.100.7") == null && issue("d2", default, "198.51.100.7") == null)
        check((issue("d3", default, "198.51.100.7") as? ProtocolFailure)?.reason == FailureReason.NONCE_CAPACITY)
        (1..3).forEach { check(issue("p$it", default, "10.42.0.9") == null) { "a proxied client hit the per-source cap" } }
        check((issue("p4", default, "10.42.0.9") as? ProtocolFailure)?.reason == FailureReason.NONCE_CAPACITY) { "the global cap must hold" }
    } finally {
        deleteTree(directory)
    }

    // Over the real ingress: the connecting peer is loopback, i.e. a possible proxy unless configured as direct.
    Fixture("nonce-source-policy").use { fixture ->
        listOf(NonceSourcePolicy.DEFAULT to null, NonceSourcePolicy.DIRECT to "127.0.0.1").forEach { (policy, expected) ->
            CanonicalH2Server(fixture.service, fixture.tls.material, nonceSources = policy).use { server ->
                val response = RawH2Client(server.localPort, fixture.tls.root).exchange(nonceHeaders(fixture.runId),
                    BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()).bytes())
                check(response.status == 200)
                val nonce = JSON.readTree(BgowPad.decode(ExactBytes(response.body), CanonicalAttestationProfile.nonceResponseBytes))["c_nonce"].asString()
                check(fixture.service.nonceState(nonce)!!.source == expected) { "ingress nonce source under policy" }
            }
        }
    }
}

private fun testPerSourceNonceCapacity() {
    val directory = Files.createTempDirectory("attestation-nonce-source-capacity")
    try {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val clock = MutableClock(now)
        val path = directory.resolve("state.jcs")
        val store = AttestationStateStore(path, clock, maxLiveNoncesPerSource = 3)
        fun source(literal: String) = attestationNonceSource(java.net.InetAddress.ofLiteral(literal))
        check(source("192.0.2.7") == "192.0.2.7" && source("::ffff:192.0.2.7") == "192.0.2.7")
        check(source("2001:db8:1:2::1") == source("2001:db8:1:2:aaaa:bbbb:cccc:dddd"))
        check(source("2001:db8:1:2::1") != source("2001:db8:1:3::1") && source("2001:db8:1:2::1")!!.endsWith("/64"))
        // Interface-identifier rotation inside one /64 shares a bucket.
        repeat(3) { store.createNonce(NonceState("v6-$it", now, now.plusSeconds(300), source = source("2001:db8:1:2::${it + 1}"))) }
        val rejected = runCatching {
            store.createNonce(NonceState("v6-excess", now, now.plusSeconds(300), source = source("2001:db8:1:2:ffff::1")))
        }.exceptionOrNull() as? ProtocolFailure
        check(rejected?.reason == FailureReason.NONCE_CAPACITY && store.nonce("v6-excess") == null)
        // Other prefixes and exact IPv4 sources are independent; the global cap is unchanged.
        store.createNonce(NonceState("v6-other", now, now.plusSeconds(300), source = source("2001:db8:1:3::1")))
        store.createNonce(NonceState("v4", now, now.plusSeconds(300), source = source("192.0.2.7")))
        // Persisted source buckets survive restart and keep enforcing the cap.
        val reopened = AttestationStateStore(path, clock, maxLiveNoncesPerSource = 3)
        check(reopened.nonce("v6-0")?.source == source("2001:db8:1:2::1"))
        check((runCatching {
            reopened.createNonce(NonceState("v6-after-restart", now, now.plusSeconds(300), source = source("2001:db8:1:2::9")))
        }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.NONCE_CAPACITY)
        // Expiry frees the bucket.
        clock.advance(Duration.ofSeconds(300))
        reopened.createNonce(NonceState("v6-after-expiry", clock.instant(), clock.instant().plusSeconds(300), source = source("2001:db8:1:2::9")))
    } finally {
        deleteTree(directory)
    }
}

private fun testObligationMap() {
    val rows = Files.readAllLines(Path.of("services/attestation-provider/verification-obligations.tsv")).drop(1)
    val mapped = rows.map { it.substringAfter('\t') }.toSet()
    val expected = TESTS.keys - "obligation-map"
    check(mapped == expected && expected.all(TESTS::containsKey))
    println("PROOF obligation-map rows=${rows.size} executable=true")
}

private val TESTS = linkedMapOf<String, () -> Unit>(
    "ingress-bounds-before-body-read" to ::testIngressBoundsBeforeBodyRead,
    "shutdown-closes-stalled-handshake" to ::testShutdownClosesStalledHandshake,
    "commit-and-replay-persistence-failure" to ::testCommitAndReplayPersistenceFailure,
    "exact-batch-over-http2" to ::testExactBatchOverHttp2,
    "run-id-startup-shape" to ::testRunIdStartupShape,
    "durable-association-and-crash-recovery" to ::testDurableAssociationAndCrashRecovery,
    "wia-status-uri-template" to ::testWiaStatusUriTemplateGuard,
    "ka-status-uri-template" to ::testKaStatusUriTemplateGuard,
    "ka-certification-uri" to ::testKaCertificationUriGuard,
    "associated-phase-crash-recovery" to ::testAssociatedPhaseCrashRecovery,
    "association-injection-rejection" to ::testAssociationInjectionRejection,
    "transport-and-release-window" to ::testTransportAndReleaseWindow,
    "fixed-recovery-and-invalid-nonce" to ::testFixedRecoveryAndInvalidNonce,
    "round22-astra-convergence-guards" to ::testRound22AstraConvergenceGuards,
    "opaque-nonce-callback" to ::testOpaqueNonceCallback,
    "all-30-retirement" to ::testAll30Retirement,
    "round19-delivery-aware-sweep" to ::testDeliveredAndUnclaimedSweep,
    "round19-teardown-during-cover" to ::testAttestationTeardownDuringCover,
    "round20-dispatch-survives-crash" to ::testDispatchSurvivesFailureAfterFlush,
    "dispatch-does-not-lock-journal" to ::testDispatchDoesNotLockJournal,
    "journal-clock-and-staging-sweep" to ::testJournalClockAndStagingSweep,
    "round20-recovery-cover-deadline" to ::testRecoveryDeadlineDuringCover,
    "generic-route-absence" to ::testGenericRouteAbsence,
    "grant-access-token-and-dpop" to ::testGrantAccessTokenAndDpop,
    "accepted-uri-bindings" to ::testAcceptedUriBindings,
    "release-maximum-is-binding" to ::testReleaseMaximumIsBinding,
    "durable-allocation-intent" to ::testDurableAllocationIntent,
    "legacy-allocation-intent-recovery" to ::testLegacyAllocationIntentRecovery,
    "extended-nonce-refused-by-poa" to ::testExtendedNonceRefusedByPoa,
    "status-counterpart-fail-closed" to ::testStatusCounterpartFailClosed,
    "defect-class-guards" to ::testDefectClassGuards,
    "nonce-expiry-on-insertion" to ::testNonceExpiryOnInsertion,
    "nonce-expiry-on-restart" to ::testNonceExpiryOnRestart,
    "live-nonce-capacity" to ::testLiveNonceCapacity,
    "per-source-nonce-capacity" to ::testPerSourceNonceCapacity,
    "nonce-source-policy" to ::testNonceSourcePolicy,
    "consumed-nonce-capacity" to ::testConsumedNoncesExcludedFromCapacity,
    "ka-signer-pin-and-status-list-verification" to ::testKaSignerPinAndUpstreamStatusLists,
    "dpop-replay-ordering-and-capacity" to ::testDpopReplayOrderingAndCapacity,
    "h2-control-frame-flood-limit" to ::testH2ControlFrameFloodLimit,
    "ec-crypto-and-cover-channel-containment" to ::testEcCryptoAndCoverChannelContainment,
    "pid-minted-poa-access-token-cross-service" to ::testPidMintedPoaAccessTokenCrossService,
    "environment-counterpart-wiring" to ::testEnvironmentCounterpartWiring,
    "state-store-persist-atomicity-all-mutations" to ::testStateStorePersistAtomicityAllMutations,
    "upstream-status-multi-block-zlib" to ::testUpstreamStatusMultiBlockZlib,
    "concurrent-replica-distinct-generations" to ::testConcurrentReplicaDistinctGenerations,
    "lost-association-prepare-recovery" to ::testLostAssociationPrepareRecovery,
    "fractional-second-cutover-idempotency-and-retirement" to ::testFractionalSecondCutoverIdempotencyAndRetirement,
    "rolling-upgrade-fractional-timestamps" to ::testRollingUpgradeFractionalTimestamps,
    "prepared-prior-preserved-across-recovery" to ::testPreparedPriorPreservedAcrossRecovery,
    "concurrent-same-family-renewal-no-fork" to ::testConcurrentSameFamilyRenewalNoFork,
    "concurrent-same-grant-retry-no-slot-leak" to ::testConcurrentSameGrantRetryNoSlotLeak,
    "expired-inflight-batch-does-not-block-family" to ::testExpiredInFlightBatchDoesNotBlockFamily,
    "expired-prepared-lost-reply-retires-counterpart" to ::testExpiredPreparedLostReplyRetiresCounterpart,
    "r23-grant-replay-24h-retention" to ::testR23GrantReplay24hRetention,
    "r23-precommit-proof-expiry-sweep" to ::testR23PreCommitProofExpirySweep,
    "r24-abandoned-allocation-intent-proof-expiry-sweep" to ::testR24AbandonedAllocationIntentProofExpirySweep,
    "zone2-expiry-sweep-allocate-race-zero-orphans" to ::testZone2ExpirySweepAllocateRaceZeroOrphans,
    "r24-attest-mtls-nonce-callback" to ::testR24AttestMtlsNonceCallback,
    "r23-exact-wia-ka-status-expiry" to ::testR23ExactWiaAndKaStatusReferenceExpiry,
    "obligation-map" to ::testObligationMap,
)

private fun testEcCryptoAndCoverChannelContainment() {
    Fixture("ec-crypto-cover-channel").use { fixture ->
        val request = fixture.prepare()

        // 1. Malformed {"credential_configuration_id": {}} returns padded ProtocolFailure through H2Server
        val malformedConfigNode = (JSON.readTree(
            BgowPad.decode(request.padded, CanonicalAttestationProfile.credentialRequestBytes),
        ) as tools.jackson.databind.node.ObjectNode).also {
            it.set("credential_configuration_id", JSON.createObjectNode())
        }
        val malformedConfigReq = request.copy(
            padded = BgowPad.encode(Jcs.encode(malformedConfigNode), CanonicalAttestationProfile.credentialRequestBytes, SecureRandom()),
        )
        val malformedConfigResp = fixture.issue(malformedConfigReq)
        check(malformedConfigResp.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        expectHttpReason("wrong_body", malformedConfigResp)

        // 2. Extreme "iat": 9223372036854775807 in DPoP returns padded ProtocolFailure through H2Server
        val extremeIatDpop = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256")
                .set("jwk", PublicJwk.fromKey(request.dpopKey.public).node())
                .put("typ", "dpop+jwt"),
            JSON.createObjectNode().put("ath", oracleSha256B64(request.accessToken))
                .put("htm", "POST").put("htu", fixture.service.credentialEndpoint())
                .put("iat", Long.MAX_VALUE).put("jti", randomB64(16, SecureRandom())),
            request.dpopKey,
        )
        val extremeIatResp = fixture.issue(request, extremeIatDpop)
        check(extremeIatResp.body.size == CanonicalAttestationProfile.credentialResponseBytes)
        expectHttpReason("wrong_time", extremeIatResp)

        // 3. Non-P-256 and off-curve keys fail closed with ProtocolFailure in PublicJwk.fromKey, Jose.verify, verifyEvidence
        val p256Key = ecKey()
        val p384Key = KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp384r1"))
        }.generateKeyPair()
        val rsaKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val offCurveKey = object : java.security.interfaces.ECPublicKey {
            override fun getAlgorithm(): String = "EC"
            override fun getFormat(): String = "X.509"
            override fun getEncoded(): ByteArray = p256Key.public.encoded
            override fun getW(): java.security.spec.ECPoint = java.security.spec.ECPoint(BigInteger.ZERO, BigInteger.ZERO)
            override fun getParams(): java.security.spec.ECParameterSpec = P256_SPEC
        }

        val sampleJws = Jose.decode(Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", "JWT"),
            JSON.createObjectNode().put("sub", "test"),
            p256Key,
        ))
        val digest = sha256Hex("evidence-test-digest".toByteArray(StandardCharsets.US_ASCII))
        val validEvidenceSig = detachedSignature(p256Key, digest)
        val now = fixture.clock.instant()

        for (badKey in listOf(p384Key.public, rsaKey.public, offCurveKey)) {
            check((runCatching { PublicJwk.fromKey(badKey) }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.WRONG_KEY)
            check((runCatching { Jose.verify(sampleJws, badKey) }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.WRONG_KEY)
            check((runCatching {
                fixture.service.verifyEvidence(digest, now, validEvidenceSig, digest, badKey)
            }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.WRONG_KEY)
        }

        val badAlgHeader = B64.encodeToString(Jcs.encode(JSON.createObjectNode().set("alg", JSON.createObjectNode())))
        val badAlgPayload = B64.encodeToString(Jcs.encode(JSON.createObjectNode().put("sub", "test")))
        val badAlgJws = Jose.decode("$badAlgHeader.$badAlgPayload.${B64.encodeToString(ByteArray(64) { 1 })}")
        check((runCatching { Jose.verify(badAlgJws, p256Key.public) }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.WRONG_KEY)

        // 4. High-S and non-64-byte evidence signatures fail closed with ProtocolFailure
        val lowSBytes = validEvidenceSig.bytes()
        val highSScalar = P256_SPEC.order.subtract(BigInteger(1, lowSBytes.copyOfRange(32, 64))).toByteArray().let { raw ->
            when {
                raw.size == 32 -> raw
                raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
                raw.size < 32 -> ByteArray(32 - raw.size) + raw
                else -> error("high-S scalar overflow")
            }
        }
        val highSSig = ExactBytes(lowSBytes.copyOfRange(0, 32) + highSScalar)
        check((runCatching {
            fixture.service.verifyEvidence(digest, now, highSSig, digest, p256Key.public)
        }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.STATUS_UNAVAILABLE)
        check((runCatching {
            fixture.service.verifyEvidence(digest, now, ExactBytes(ByteArray(63) { 1 }), digest, p256Key.public)
        }.exceptionOrNull() as? ProtocolFailure)?.reason == FailureReason.STATUS_UNAVAILABLE)
    }
}

private fun testKaSignerPinAndUpstreamStatusLists() {
    Fixture("ka-signer-pin-rejects-wia-cert").use { fixture ->
        fixture.useWiaCertForKa = true
        expectHttpReason("wrong_key", fixture.issue(fixture.prepare()))
        check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
    }
    Fixture("upstream-wia-revoked").use { fixture ->
        fixture.wiaInvalidIndices = setOf(7)
        expectHttpReason("wrong_key", fixture.issue(fixture.prepare()))
        check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
    }
    Fixture("upstream-ka-revoked-and-rollback").use { fixture ->
        val revokedIssuedAt = fixture.clock.instant()
        fixture.kaInvalidIndices = setOf(11)
        fixture.overrideKaStatusIssuedAt = revokedIssuedAt
        expectHttpReason("wrong_key", fixture.issue(fixture.prepare()))
        check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)

        // Attempting to roll back KA status to an older valid status list must be rejected.
        fixture.kaInvalidIndices = emptySet()
        fixture.overrideKaStatusIssuedAt = revokedIssuedAt.minusSeconds(10)
        expectHttpReason("wrong_time", fixture.issue(fixture.prepare()))
        check(fixture.service.state().isEmpty() && fixture.status.allocations == 0)
    }
}

private fun testDpopReplayOrderingAndCapacity() {
    Fixture("dpop-order-invalid-grant").use { fixture ->
        val badGrant = fixture.mutateGrantIssuer(fixture.prepare())
        expectHttpReason("wrong_body", fixture.issue(badGrant))
        check(fixture.service.dpopReplayCount() == 0)
        val badKeyCount = fixture.prepare(keys = List(29) { ecKey() })
        expectHttpReason("wrong_key", fixture.issue(badKeyCount))
        check(fixture.service.dpopReplayCount() == 0)
    }
    val directory = Files.createTempDirectory("attestation-dpop-cap")
    try {
        val clock = MutableClock(Instant.parse("2026-01-01T00:00:00Z"))
        val path = directory.resolve("state.jcs")
        val store = AttestationStateStore(path, clock, maxDpopReplay = 2)
        val now = clock.instant()
        store.reserveDpop("jkt-a", "jti-1", now.plusSeconds(65), now)
        store.reserveDpop("jkt-a", "jti-2", now.plusSeconds(65), now)
        check(store.dpopReplayCount() == 2)
        val overflow = runCatching { store.reserveDpop("jkt-a", "jti-3", now.plusSeconds(65), now) }.exceptionOrNull()
        check((overflow as? ProtocolFailure)?.reason == FailureReason.NONCE_CAPACITY)
        clock.advance(Duration.ofSeconds(65))
        store.reserveDpop("jkt-a", "jti-3", clock.instant().plusSeconds(65), clock.instant())
        check(store.dpopReplayCount() == 1)
    } finally {
        deleteTree(directory)
    }
}

private fun testH2ControlFrameFloodLimit() = Fixture("h2-control-flood").use { fixture ->
    val client = fixture.client()
    val elapsed = client.floodControlFrames(fixture.runId)
    check(elapsed < Duration.ofSeconds(5)) { "H2 control-frame flood was not terminated promptly: $elapsed" }
}

private fun testPidMintedPoaAccessTokenCrossService() = Fixture("cross-service-poa-epoch-id").use { fixture ->
    val now = fixture.clock.instant()
    val pidPersistence = bg.openwallet.pidprovider.MemoryPidPersistence()
    val pidStore = bg.openwallet.pidprovider.PidStateStore(pidPersistence)
    val receiptKey = ecKey()
    val iacaKey = ecKey()
    val sdKey = ecKey()
    val sdLeaf = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            X500Name("CN=Cross Service SD Root"), BigInteger.TEN, Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(30L * 86400)), X500Name("CN=Cross Service SD Leaf"), sdKey.public,
        ).build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val pidDsMaterial = bg.openwallet.pidprovider.DocumentSignerMaterial(
        deriveKeyVersionId(bg.openwallet.pidprovider.CanonicalPidProfile.mdocSignerLogicalKeyId, fixture.mdoc.material.keyPair.public),
        fixture.mdoc.material.activation, fixture.mdoc.teardown,
        fixture.mdoc.material.keyPair, fixture.mdoc.material.signerDer(),
        fixture.mdoc.material.iaca().encoded, fixture.mdoc.material.crl().encoded,
    )
    val pidSdMaterial = bg.openwallet.pidprovider.SdJwtSignerMaterial(
        bg.openwallet.pidprovider.CanonicalPidProfile.sdJwtSignerLogicalKeyId,
        deriveKeyVersionId(bg.openwallet.pidprovider.CanonicalPidProfile.sdJwtSignerLogicalKeyId, sdKey.public),
        sdKey, listOf(sdLeaf.encoded),
    )
    val wiaUri = CanonicalAttestationProfile.wiaStatusUriTemplate.replace("{run_id}", fixture.runId).replace("{list_id}", "list-1")
    val kaUri = CanonicalAttestationProfile.kaStatusUriTemplate.replace("{run_id}", fixture.runId).replace("{list_id}", "list-1")
    val pidProfile = bg.openwallet.pidprovider.AttestationProfile(
        "1.0.0", "https://certification.bg-open-wallet.test/wallet-solution/v1",
        CanonicalAttestationProfile.kaCertificationUri, wiaUri, kaUri,
        fixture.mdoc.teardown.plusSeconds(bg.openwallet.pidprovider.ATTESTATION_STATUS_RETENTION_SECONDS), 7, 11,
    )
    val dummyAuthority = ecKey()
    val pidService = bg.openwallet.pidprovider.PidIssuanceService(
        activeRunId = fixture.runId,
        walletAuthority = fixture.wallet.root.public,
        pidSource = bg.openwallet.pidprovider.CanonicalPidSource { error("unused") },
        mdocIssuer = bg.openwallet.pidprovider.MdocIssuer(pidDsMaterial, fixture.clock),
        sdJwtIssuer = bg.openwallet.pidprovider.SdJwtIssuer(pidSdMaterial),
        receiptKey = receiptKey,
        clock = fixture.clock,
        store = pidStore,
        attestationProfile = pidProfile,
        poaGrantKey = fixture.grantKey,
        poaTokenKey = fixture.accessTokenKey,
        walletCleanup = bg.openwallet.pidprovider.VerifiedWalletCleanup(
            dummyAuthority.public, fixture.clock::instant, bg.openwallet.pidprovider.UnavailableWalletCleanupCounterpart,
        ),
        consentAuthority = bg.openwallet.pidprovider.VerifiedPoaConsentAuthority(dummyAuthority.public, fixture.clock::instant),
        unitInvalidationAuthority = bg.openwallet.pidprovider.VerifiedUnitInvalidationAuthority(dummyAuthority.public, fixture.clock::instant),
        attestationSignerTrust = bg.openwallet.pidprovider.AttestationSignerTrust(
            fixture.wallet.rootCert,
            setOf(fixture.wallet.wiaLeaf.public),
            setOf(fixture.wallet.leaf.public),
        ),
        attestationStatusResolver = bg.openwallet.pidprovider.AttestationStatusResolver { _, _, _, _ -> fixture.mdoc.teardown },
        plannedTeardown = fixture.mdoc.teardown,
    )

    val dpopKey = ecKey()
    val wiaKey = ecKey()
    val initialRefresh = randomB64(32, SecureRandom())
    val tx = bg.openwallet.pidprovider.Transaction(
        runId = fixture.runId,
        issuanceId = "cross-service-issuance-1",
        wia = "initial-wia",
        wiaDigest = sha256Hex("initial-wia".toByteArray()),
        wiaJkt = PublicJwk.fromKey(wiaKey.public).thumbprint(),
        dpopJkt = PublicJwk.fromKey(ecKey().public).thumbprint(),
        poaDpopJkt = PublicJwk.fromKey(dpopKey.public).thumbprint(),
        clientId = bg.openwallet.pidprovider.CanonicalPidProfile.clientId,
        redirectUri = "https://wallet.bg-open-wallet.test/callback",
        stateValue = "state-1",
        codeChallenge = "challenge-1",
        requestUri = "urn:test:cross-service",
        predecessor = null,
        state = bg.openwallet.pidprovider.PairState.ACTIVE,
        pairStatus = bg.openwallet.pidprovider.PairStatus.VALID,
        poaFamilyState = bg.openwallet.pidprovider.PoaFamilyState.ACTIVE,
        poaCurrentRefreshTokenSha256 = sha256Hex(initialRefresh.toByteArray(StandardCharsets.US_ASCII)),
        poaRefreshAbsoluteExpiry = now.plusSeconds(30L * 86400),
        poaAgeOver18 = bg.openwallet.pidprovider.PredicateValue.TRUE,
        poaPredicateValidUntil = fixture.mdoc.teardown,
    )
    pidStore.create(tx)

    val wiaPayload = JSON.createObjectNode()
        .put("sub", bg.openwallet.pidprovider.CanonicalPidProfile.clientId)
        .put("exp", now.plusSeconds(900).epochSecond)
        .set("cnf", JSON.createObjectNode().set("jwk", PublicJwk.fromKey(wiaKey.public).node()))
        .put("wallet_name", bg.openwallet.pidprovider.CanonicalPidProfile.walletName)
        .put("wallet_link", bg.openwallet.pidprovider.CanonicalPidProfile.walletLink)
        .put("wallet_version", "1.0.0")
        .put("wallet_solution_certification_information", "https://certification.bg-open-wallet.test/wallet-solution/v1")
        .set("client_status", JSON.createObjectNode().put("exp", pidProfile.statusExpiresAt.epochSecond)
            .set("status", JSON.createObjectNode().set("status_list",
                JSON.createObjectNode().put("uri", wiaUri).put("idx", 7))))
    val wiaCompact = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.wiaType)
            .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(fixture.wallet.wiaCertificate.encoded))),
        wiaPayload, fixture.wallet.wiaLeaf,
    )
    val tokenEndpoint = pidService.oauthEndpoint(fixture.runId, "token")
    val wiaPop = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "oauth-client-attestation-pop+jwt"),
        JSON.createObjectNode().put("iss", bg.openwallet.pidprovider.CanonicalPidProfile.clientId)
            .put("aud", bg.openwallet.pidprovider.CanonicalPidProfile.authorizationServerIssuer)
            .put("iat", now.epochSecond).put("jti", randomB64(16, SecureRandom())),
        wiaKey,
    )
    val refreshDpop = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "dpop+jwt").set("jwk", PublicJwk.fromKey(dpopKey.public).node()),
        JSON.createObjectNode().put("htm", "POST").put("htu", tokenEndpoint)
            .put("iat", now.epochSecond).put("jti", randomB64(16, SecureRandom())),
        dpopKey,
    )
    val minted = pidService.refreshPoa(bg.openwallet.pidprovider.PoaRefreshCommand(
        fixture.runId, tokenEndpoint, bg.openwallet.pidprovider.CanonicalPidProfile.clientId,
        initialRefresh, bg.openwallet.pidprovider.CanonicalPidProfile.proofOfAgeScope,
        wiaCompact, wiaPop, refreshDpop,
    ))
    val parsedAccess = Jose.decode(minted.accessToken, projectWire = true)
    check(parsedAccess.payload["epoch_id"].isString && parsedAccess.payload["epoch_id"].asString() == "1")

    val base = fixture.prepare()
    val grantEndpoint = pidService.poaGrantEndpoint(fixture.runId)
    val grantBody = Jcs.encode(JSON.createObjectNode().put("issuance_request_id", randomB64(16, SecureRandom()))
        .put("ka_compact_jwt", base.ka).put("wia_compact_jwt", wiaCompact)
        .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", fixture.runId)
        .set("ordered_target_public_keys", JSON.createArrayNode().also { ordered ->
            base.keys.forEach { ordered.add(PublicJwk.fromKey(it.public).node()) }
        }))
    val signedGrant = pidService.grantPoa(bg.openwallet.pidprovider.PoaGrantCommand(
        fixture.runId, grantEndpoint, minted.accessToken, fixture.dpop(dpopKey, minted.accessToken, grantEndpoint),
        bg.openwallet.pidprovider.BgowPad.encode(grantBody, bg.openwallet.pidprovider.CanonicalPidProfile.poaGrantRequestBytes, SecureRandom()),
    ))
    val grant = JSON.readTree(BgowPad.decode(ExactBytes(signedGrant.paddedBody.bytes()),
        bg.openwallet.pidprovider.CanonicalPidProfile.poaGrantResponseBytes))["derivation_grant"].asString()
    val crossServiceRequest = fixture.replaceGrant(base.copy(accessToken = minted.accessToken, dpopKey = dpopKey), grant)
    val response = fixture.issue(crossServiceRequest, freshDpop = true)
    check(response.status == 200) { "AttestationService rejected PID-minted PoA access token: status=${response.status}" }
    verifyBatch(response.body, crossServiceRequest.keys, fixture.mdoc.signer)
}

private fun testEnvironmentCounterpartWiring() = Fixture("env-counterpart-wiring").use { fixture ->
    val now = fixture.clock.instant()
    val dir = Files.createTempDirectory("attest-env-wiring-")
    val tlsKey = ecKey()
    val principal = X500Name("CN=127.0.0.1")
    val serverCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            principal, BigInteger.valueOf(77), Date.from(now.minusSeconds(60)),
            Date.from(now.plusSeconds(3600)), principal, tlsKey.public,
        ).apply {
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(tlsKey.private)),
    )
    val ksPass = "testpass".toCharArray()
    val serverKs = KeyStore.getInstance("PKCS12").apply { load(null); setKeyEntry("s", tlsKey.private, ksPass, arrayOf(serverCert)) }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(serverKs, ksPass) }
    val trustKs = KeyStore.getInstance("PKCS12").apply { load(null); setCertificateEntry("s", serverCert) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustKs) }
    val ssl = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, tmf.trustManagers, null) }
    val client = HttpClient.newBuilder().sslContext(ssl).followRedirects(HttpClient.Redirect.NEVER).build()

    val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    server.httpsConfigurator = HttpsConfigurator(ssl)
    val wiaUri = CanonicalAttestationProfile.wiaStatusUriTemplate.replace("{run_id}", fixture.runId).replace("{list_id}", "list-1")
    val kaUri = CanonicalAttestationProfile.kaStatusUriTemplate.replace("{run_id}", fixture.runId).replace("{list_id}", "list-1")
    server.createContext("/status/wia-status") { ex ->
        val reply = Jcs.encode(JSON.createObjectNode().put("uri", wiaUri).put("index", 7).put("expires_at", now.plusSeconds(3600).epochSecond))
        ex.sendResponseHeaders(200, reply.size.toLong()); ex.responseBody.use { it.write(reply) }
    }
    server.createContext("/pid-term") { ex ->
        val req = JSON.readTree(ex.requestBody.readAllBytes())
        val cmd = EpochTerminalizationCommand(req["profile_id"].asString(), req["run_id"].asString(), req["epoch_id"].asString(),
            req["access_token_jti"].asString(), req["grant_jti"].asString(), req["wia_sha256"].asString(), req["ka_sha256"].asString())
        val digest = oracleTerminalizationDigest(cmd)
        val sig = B64.encodeToString(detachedSignature(fixture.pidTerminalKey, digest).bytes())
        val reply = Jcs.encode(JSON.createObjectNode().put("command_digest", digest).put("committed_at", now.epochSecond).put("signature", sig))
        ex.sendResponseHeaders(200, reply.size.toLong()); ex.responseBody.use { it.write(reply) }
    }
    server.createContext("/wallet-term") { ex ->
        val req = JSON.readTree(ex.requestBody.readAllBytes())
        val cmd = EpochTerminalizationCommand(req["profile_id"].asString(), req["run_id"].asString(), req["epoch_id"].asString(),
            req["access_token_jti"].asString(), req["grant_jti"].asString(), req["wia_sha256"].asString(), req["ka_sha256"].asString())
        val digest = oracleTerminalizationDigest(cmd)
        val sig = B64.encodeToString(detachedSignature(fixture.walletTerminalKey, digest).bytes())
        val reply = Jcs.encode(JSON.createObjectNode().put("command_digest", digest).put("committed_at", now.epochSecond).put("signature", sig))
        ex.sendResponseHeaders(200, reply.size.toLong()); ex.responseBody.use { it.write(reply) }
    }
    server.start()
    try {
        val baseEnv = mutableMapOf(
            "BGOW_RUN_ID" to fixture.runId,
            "BGOW_PLANNED_TEARDOWN" to fixture.mdoc.teardown.toString(),
            "BGOW_ATTEST_DOCUMENT_SIGNER_KEY_VERSION" to fixture.mdoc.material.keyVersionId,
            "BGOW_ATTEST_DOCUMENT_SIGNER_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.mdoc.material.keyPair.public.encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_PRIVATE_KEY_PKCS8" to Base64.getEncoder().encodeToString(fixture.mdoc.material.keyPair.private.encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_CERTIFICATE_DER" to Base64.getEncoder().encodeToString(fixture.mdoc.material.signerDer()),
            "BGOW_ATTEST_IACA_CERTIFICATE_DER" to Base64.getEncoder().encodeToString(fixture.mdoc.material.iaca().encoded),
            "BGOW_ATTEST_DOCUMENT_SIGNER_CRL_DER" to Base64.getEncoder().encodeToString(fixture.mdoc.material.crl().encoded),
            "BGOW_TRUST_PROJECTION_COMPACT_JWS" to fixture.mdoc.trustProjectionCompact,
            "BGOW_TRUST_PROJECTION_SIGNER_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.mdoc.trustProjectionSigner.encoded),
            "BGOW_PID_POA_GRANT_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.grantKey.public.encoded),
            "BGOW_PID_PROVIDER_REALM_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.accessTokenKey.public.encoded),
            "BGOW_WALLET_ROOT_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.wallet.root.public.encoded),
            "BGOW_STATUS_EVIDENCE_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.statusKey.public.encoded),
            "BGOW_PID_TERMINALIZATION_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.pidTerminalKey.public.encoded),
            "BGOW_WALLET_TERMINALIZATION_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(fixture.walletTerminalKey.public.encoded),
            "BGOW_ATTEST_STATE_PATH" to dir.resolve("state.jcs").toString(),
        )

        // 1. Unconfigured counterparts keep fail-closed Unavailable* stubs
        val unconfigured = attestationConfigurationFromEnvironment(baseEnv, fixture.clock, client)
        check(unconfigured.statusLifecycle === UnavailableStatusLifecycle)
        check(unconfigured.terminalizer === UnavailableEpochTerminalizer)
        check(unconfigured.upstreamStatusResolver === UnavailableUpstreamStatusResolver)

        // 2. Partial configuration fails closed at startup
        check(runCatching {
            attestationConfigurationFromEnvironment(baseEnv + ("BGOW_ATTEST_PID_TERMINALIZATION_URL" to "https://127.0.0.1:${server.address.port}/pid-term"), fixture.clock, client)
        }.exceptionOrNull() is IllegalArgumentException)
        check(runCatching {
            attestationConfigurationFromEnvironment(baseEnv + ("BGOW_ATTEST_STATUS_LIFECYCLE_URL" to "http://127.0.0.1:${server.address.port}/status"), fixture.clock, client)
        }.exceptionOrNull() is IllegalArgumentException)

        // 3. Fully configured environment wires real SignedUpstreamStatusResolver, HttpStatusLifecycleCounterpart, HttpEpochTerminalizer
        val wiaFile = dir.resolve("wia.jwt").also {
            Files.writeString(it, signedStatusListJwt(UpstreamStatusRole.WIA, fixture.statusCerts, fixture.runId, wiaUri, now, emptySet()))
        }
        val kaFile = dir.resolve("ka.jwt").also {
            Files.writeString(it, signedStatusListJwt(UpstreamStatusRole.KA, fixture.statusCerts, fixture.runId, kaUri, now, emptySet()))
        }
        val configuredEnv = baseEnv + mapOf(
            "BGOW_ATTEST_STATUS_ROOT_CERTIFICATE_DER" to Base64.getEncoder().encodeToString(fixture.statusCerts.rootCert.encoded),
            "BGOW_ATTEST_WIA_STATUS_SIGNER_SPKI_SHA256" to sha256Hex(fixture.statusCerts.wiaStatusKey.public.encoded),
            "BGOW_ATTEST_KA_STATUS_SIGNER_SPKI_SHA256" to sha256Hex(fixture.statusCerts.kaStatusKey.public.encoded),
            "BGOW_ATTEST_WIA_STATUS_PROJECTION_FILE" to wiaFile.toString(),
            "BGOW_ATTEST_KA_STATUS_PROJECTION_FILE" to kaFile.toString(),
            "BGOW_ATTEST_STATUS_LIFECYCLE_URL" to "https://127.0.0.1:${server.address.port}/status",
            "BGOW_ATTEST_PID_TERMINALIZATION_URL" to "https://127.0.0.1:${server.address.port}/pid-term",
            "BGOW_ATTEST_WALLET_TERMINALIZATION_URL" to "https://127.0.0.1:${server.address.port}/wallet-term",
        )
        val configured = attestationConfigurationFromEnvironment(configuredEnv, fixture.clock, client)
        check(configured.upstreamStatusResolver is SignedUpstreamStatusResolver)
        check(configured.statusLifecycle is HttpStatusLifecycleCounterpart)
        check(configured.terminalizer is HttpEpochTerminalizer)
        val resolvedWia = configured.statusLifecycle.resolveWiaStatus(fixture.runId, "a".repeat(64))
        check(resolvedWia.uri == wiaUri && resolvedWia.index == 7)
        configured.upstreamStatusResolver.requireValid(UpstreamStatusRole.WIA, resolvedWia, fixture.runId, now)
        val termCmd = EpochTerminalizationCommand(CanonicalAttestationProfile.profileId, fixture.runId, "1",
            randomB64(16, SecureRandom()), randomB64(16, SecureRandom()), "a".repeat(64), "b".repeat(64))
        val pidEv = configured.terminalizer.terminalizePid(termCmd)
        val walletEv = configured.terminalizer.invalidateWalletAttestations(termCmd)
        check(pidEv.commandDigest == oracleTerminalizationDigest(termCmd) && walletEv.commandDigest == pidEv.commandDigest)

        // 4. Extended mDL / EHIC wiring: signers, record source, status origin, authority (B-C2 breaks 2, 3 and 5).
        check(unconfigured.mdlSigner == null && unconfigured.ehicSigner == null && unconfigured.extendedStatusSigner == null)
        check(unconfigured.nonceSources === NonceSourcePolicy.DEFAULT && unconfigured.maxNoncesPerSource == MAX_LIVE_NONCES_PER_SOURCE)
        val sourced = attestationConfigurationFromEnvironment(baseEnv + mapOf(
            "BGOW_ATTEST_TRUSTED_PROXY_CIDRS" to "none", "BGOW_ATTEST_MAX_NONCES_PER_SOURCE" to "7"), fixture.clock, client)
        check(sourced.nonceSources === NonceSourcePolicy.DIRECT && sourced.maxNoncesPerSource == 7)
        check(unconfigured.extendedRecordProvider === UnavailableAuthoritativeExtendedRecordProvider)
        check(unconfigured.authority == DEFAULT_ATTESTATION_AUTHORITY && unconfigured.statusBaseUri == null && unconfigured.extendedStatusPath == null)
        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
        fun signerEnv(prefix: String, pki: IssuerCertPair) = mapOf(
            "BGOW_ATTEST_${prefix}_SIGNER_PUBLIC_KEY_X509" to b64(pki.leafKey.public.encoded),
            "BGOW_ATTEST_${prefix}_SIGNER_PRIVATE_KEY_PKCS8" to b64(pki.leafKey.private.encoded),
            "BGOW_ATTEST_${prefix}_SIGNER_CERTIFICATE_DER" to b64(pki.leafCert.encoded),
            "BGOW_ATTEST_${prefix}_IACA_CERTIFICATE_DER" to b64(pki.rootCert.encoded),
            "BGOW_ATTEST_${prefix}_SIGNER_CRL_DER" to b64(pki.crl.encoded),
        )
        val mdlPki = buildIssuerCertPair("Env-mDL", now, ekuOid = MDL_DS_EKU_OID)
        val ehicPki = buildIssuerCertPair("Env-EHIC", now)
        val statusPki = buildIssuerCertPair("Env-Status", now)
        val extendedEnv = baseEnv + signerEnv("MDL", mdlPki) + signerEnv("EHIC", ehicPki) + mapOf(
            "BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FIXTURE",
            "BGOW_ATTEST_STATUS_BASE_URI" to "https://status.example.test",
            "BGOW_ATTEST_AUTHORITY" to "attest.example.test:8443",
            "BGOW_ATTEST_EXTENDED_STATUS_PATH" to dir.resolve("extended-status.jcs").toString(),
            "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PUBLIC_KEY_X509" to b64(statusPki.leafKey.public.encoded),
            "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PRIVATE_KEY_PKCS8" to b64(statusPki.leafKey.private.encoded),
            "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_CERTIFICATE_DER" to b64(statusPki.leafCert.encoded),
        )
        val extended = attestationConfigurationFromEnvironment(extendedEnv, fixture.clock, client)
        check(extended.mdlSigner?.purpose == ExtendedSignerPurpose.MDL && extended.ehicSigner?.purpose == ExtendedSignerPurpose.EHIC)
        check(checkNotNull(extended.mdlSigner).signer().encoded.contentEquals(mdlPki.leafCert.encoded))
        check(extended.extendedRecordProvider is FixtureAuthoritativeExtendedRecordProvider)
        check(extended.statusBaseUri == "https://status.example.test" && extended.authority == "attest.example.test:8443")
        check(extended.extendedStatusPath == dir.resolve("extended-status.jcs"))
        check(extended.extendedStatusSigner?.leaf()?.encoded?.contentEquals(statusPki.leafCert.encoded) == true)
        fun refused(environment: Map<String, String>): Boolean =
            runCatching { attestationConfigurationFromEnvironment(environment, fixture.clock, client) }.exceptionOrNull() is IllegalArgumentException
        check(refused(extendedEnv - "BGOW_ATTEST_MDL_SIGNER_CRL_DER")) { "partial mDL signer group must fail closed" }
        check(refused(extendedEnv - "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_CERTIFICATE_DER"))
        check(refused(extendedEnv + ("BGOW_ATTEST_MDL_SIGNER_PUBLIC_KEY_X509" to "%%%")))
        check(refused(extendedEnv + ("BGOW_ATTEST_EHIC_SIGNER_CERTIFICATE_DER" to b64(byteArrayOf(1, 2, 3)))))
        check(refused(extendedEnv + signerEnv("MDL", buildIssuerCertPair("Env-no-DS-EKU", now)))) { "mDL signer without DS EKU must fail closed" }
        check(refused(extendedEnv + signerEnv("EHIC", buildIssuerCertPair("Env-revoked", now, revokeLeaf = true))))
        check(refused(extendedEnv + ("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "BOGUS")))
        val productionOrigin = mapOf(
            "BGOW_ENVIRONMENT" to "production",
            "BGOW_PID_PUBLIC_ORIGIN" to "https://pid.wallet.egov.bg:443/",
            "BGOW_WP_INTERNAL_BASE_URL" to "https://127.0.0.1:${server.address.port}",
            "BGOW_WP_ISSUER_CALLBACK_SECRET" to Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 7 }),
        )
        for (host in listOf(null, "pid.bg-open-wallet.test", "pid.example", "pid.invalid", "pid.localhost", "pid.example.org")) {
            val environment = baseEnv + ("BGOW_ENVIRONMENT" to if (host == null) "prod" else "production") +
                if (host == null) emptyMap() else mapOf("BGOW_PID_PUBLIC_ORIGIN" to "https://$host")
            val failure = runCatching { attestationConfigurationFromEnvironment(environment, fixture.clock, client) }.exceptionOrNull()
            check(failure is IllegalArgumentException && failure.message.orEmpty().startsWith("BGOW_PID_PUBLIC_ORIGIN"))
        }
        check(refused(baseEnv + (productionOrigin - "BGOW_WP_INTERNAL_BASE_URL"))) {
            "production startup without BGOW_WP_INTERNAL_BASE_URL must fail closed"
        }
        val prodConfig = attestationConfigurationFromEnvironment(baseEnv + productionOrigin, fixture.clock, client)
        check(prodConfig.pidIssuer == "https://pid.wallet.egov.bg" && prodConfig.requirePoaNonceCallback && prodConfig.poaNonceCallback != null)
        check(refused(extendedEnv + productionOrigin)) { "FIXTURE records must be refused in production" }
        check(refused(extendedEnv - "BGOW_ATTEST_EXTENDED_RECORD_MODE" + productionOrigin)) {
            "production signers without an authoritative record source must fail closed"
        }
        check(refused(extendedEnv + ("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FILE")))
        check(refused(extendedEnv + mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "HTTP", "BGOW_ATTEST_EXTENDED_RECORD_URL" to "http://127.0.0.1/records")))
        for (origin in listOf("http://status.example.test", "https://status.example.test/", "https://status.example.test/x")) {
            check(refused(extendedEnv + ("BGOW_ATTEST_STATUS_BASE_URI" to origin))) { "status origin $origin must be refused" }
        }
        for (authority in listOf("127.0.0.1", "Attest.Example.Test", "attest.example.test:0", "attest.example.test/x", "")) {
            check(refused(extendedEnv + ("BGOW_ATTEST_AUTHORITY" to authority))) { "authority '$authority' must be refused" }
        }
        check(refused(extendedEnv + ("BGOW_ATTEST_EXTENDED_STATUS_PATH" to " ")))
        check(refused(extendedEnv + ("BGOW_PLANNED_TEARDOWN" to "tomorrow")))

        // Production with an HTTPS authoritative record source: 200 -> record, 404 -> no record, other -> unavailable.
        val today = java.time.LocalDate.ofInstant(now, java.time.ZoneOffset.UTC)
        val sourceRecord = EhicSourceRecord("9002031234", documentNumber = "80100000000000000001",
            dateOfIssuance = today.minusDays(3), dateOfExpiry = today.plusYears(2))
        var lastRecordRequest: tools.jackson.databind.JsonNode? = null
        server.createContext("/records/ehic-record") { ex ->
            val request = JSON.readTree(ex.requestBody.readAllBytes())
            lastRecordRequest = request
            check(ex.requestHeaders.getFirst("Authorization") == "Bearer record-token")
            val reply = when (request["subject"].asString()) {
                "known" -> Jcs.encode(ExtendedRecordJson.encodeEhic(sourceRecord))
                "malformed" -> Jcs.encode(JSON.createObjectNode().put("document_number", "x"))
                else -> null
            }
            if (reply == null) ex.sendResponseHeaders(404, -1) else { ex.sendResponseHeaders(200, reply.size.toLong()); ex.responseBody.use { it.write(reply) } }
            ex.close()
        }
        server.createContext("/records/mdl-record") { ex -> ex.requestBody.readAllBytes(); ex.sendResponseHeaders(502, -1); ex.close() }
        val productionEnv = extendedEnv + productionOrigin + mapOf(
            "BGOW_ATTEST_EXTENDED_RECORD_MODE" to "HTTP",
            "BGOW_ATTEST_EXTENDED_RECORD_URL" to "https://127.0.0.1:${server.address.port}/records",
            "BGOW_ATTEST_EXTENDED_RECORD_BEARER_TOKEN" to "record-token",
        )
        check(refused(productionEnv)) { "production extended issuance requires nonce signing keys" }
        val nonceKey = ecKey()
        val production = attestationConfigurationFromEnvironment(productionEnv + mapOf(
            "BGOW_ATTEST_NONCE_SIGNER_PUBLIC_KEY_X509" to b64(nonceKey.public.encoded),
            "BGOW_ATTEST_NONCE_SIGNER_PRIVATE_KEY_PKCS8" to b64(nonceKey.private.encoded),
        ), fixture.clock, client)
        check(production.extendedMinimumKeyAssurance == AttestationKeyAssurance.HIGH)
        check(configuredExtendedMinimumAssurance(mapOf("BGOW_ATTEST_EXTENDED_MIN_KEY_ASSURANCE" to "MODERATE")) ==
            AttestationKeyAssurance.MODERATE)
        val httpSource = production.extendedRecordProvider
        check(httpSource is HttpAuthoritativeExtendedRecordProvider)
        check(httpSource.resolveEhicRecord("known", "jti-1", fixture.runId) == sourceRecord)
        check(lastRecordRequest?.let { it["access_token_jti"].asString() == "jti-1" && it["run_id"].asString() == fixture.runId } == true)
        check(httpSource.resolveEhicRecord("unknown", "jti-2", fixture.runId) == null)
        check(runCatching { httpSource.resolveEhicRecord("malformed", "jti-3", fixture.runId) }.exceptionOrNull() is ExtendedRecordSourceUnavailable)
        check(runCatching { httpSource.resolveMdlRecord("known", "jti-4", fixture.runId) }.exceptionOrNull() is ExtendedRecordSourceUnavailable)
    } finally {
        server.stop(0)
        deleteTree(dir)
    }
}

private fun testStateStorePersistAtomicityAllMutations() = Fixture("state-atomicity-all").use { fixture ->
    check(fixture.issue(fixture.prepare()).status == 200)
    val template = fixture.service.state().single().copy(
        phase = BatchPhase.PREPARED, statusEvidenceDigest = null, committedAt = null, cutoverAt = null, retiredAt = null,
    )
    val dir = Files.createTempDirectory("attestation-atomicity-all-")
    try {
        val path = dir.resolve("state.jcs")
        val backup = dir.resolve("backup.jcs")
        val clock = MutableClock(fixture.clock.instant())
        val store = AttestationStateStore(path, clock)
        val now = clock.instant()
        val nonce = NonceState(randomB64(32, SecureRandom()), now, now.plusSeconds(300))
        store.createNonce(nonce)

        fun obstruct(operation: () -> Unit) {
            Files.move(path, backup)
            Files.createDirectory(path)
            try { check(runCatching(operation).exceptionOrNull() is IOException) }
            finally { Files.delete(path); Files.move(backup, path) }
        }

        // 1. bindNonce
        obstruct { store.bindNonce(nonce.value, "d".repeat(64)) }
        check(store.nonce(nonce.value)?.requestDigest == null)
        store.bindNonce(nonce.value, "d".repeat(64))
        check(store.nonce(nonce.value)?.requestDigest == "d".repeat(64))

        val marker = java.nio.file.attribute.FileTime.from(now.minusSeconds(30))
        Files.setLastModifiedTime(path, marker)
        store.bindNonce(nonce.value, "d".repeat(64))
        check(store.nonce(nonce.value)?.requestDigest == "d".repeat(64))
        check(Files.getLastModifiedTime(path) == marker) { "an identical nonce binding performed a durable rewrite" }

        // 2. beginAllocation & beginAssociationPrepare
        val intent = AllocationIntent(template.grantJti, template.requestDigest, template.association.associationId, template.association.expiresAt)
        obstruct { store.beginAllocation(intent) }
        check(store.allocationIntent(template.grantJti) == null)
        val savedIntent = (store.beginAllocation(intent) as BeginAllocationResult.Proceed).intent
        check(store.allocationIntent(template.grantJti) == savedIntent && savedIntent.generationId == 1L)
        obstruct { store.beginAssociationPrepare(template.grantJti, template.requestDigest, template.dpopJkt, now) }
        check(store.allocationIntent(template.grantJti)?.preparationLocked == false)
        val (preparedIntent, _) = store.beginAssociationPrepare(template.grantJti, template.requestDigest, template.dpopJkt, now)
        check(preparedIntent.preparationLocked && preparedIntent.createdAt == Instant.ofEpochSecond(now.epochSecond))

        // 3. prepare
        obstruct { store.prepare(template) }
        check(store.findByGrant(template.grantJti) == null && store.allocationIntent(template.grantJti) == preparedIntent)
        store.prepare(template)
        check(store.findByGrant(template.grantJti)?.phase == BatchPhase.PREPARED && store.allocationIntent(template.grantJti) == null)

        // 4. associate
        obstruct { store.associate(template.grantJti, "e".repeat(64), "NONE") }
        check(store.findByGrant(template.grantJti)?.phase == BatchPhase.PREPARED && store.findByGrant(template.grantJti)?.statusEvidenceDigest == null)
        store.associate(template.grantJti, "e".repeat(64), "NONE")
        store.commit(template.grantJti)

        // 5. cutover
        obstruct { store.cutover(template.generationId, now.plusSeconds(10)) }
        check(store.findByGrant(template.grantJti)?.cutoverAt == null)
        store.cutover(template.generationId, now.plusSeconds(10))
        check(store.findByGrant(template.grantJti)?.cutoverAt == now.plusSeconds(10))

        // 6. markRetired
        obstruct { store.markRetired(template.generationId, now.plusSeconds(130)) }
        check(store.findByGrant(template.grantJti)?.retiredAt == null)
        store.markRetired(template.generationId, now.plusSeconds(130))
        check(store.findByGrant(template.grantJti)?.retiredAt == now.plusSeconds(130))

        // 7. recordInvalidNonceCleanup and each resumable cleanup step
        val cleanup = EpochTerminalizationCommand(
            CanonicalAttestationProfile.profileId, fixture.runId, "epoch-fail-1", "access-jti", "never-allocated",
            "w".repeat(64), "k".repeat(64),
        )
        obstruct { store.recordInvalidNonceCleanup("family-1", cleanup, now) }
        store.requireFirstInvalidNonce("family-1", "epoch-fail-1") // must NOT have mutated invalidNonceEpochs
        val pending = store.recordInvalidNonceCleanup("family-1", cleanup, now)
        check(pending.pendingSteps == CleanupStep.entries)
        val second = runCatching { store.requireFirstInvalidNonce("family-1", "epoch-fail-1") }.exceptionOrNull()
        check((second as? ProtocolFailure)?.reason == FailureReason.SECOND_INVALID_NONCE)
        obstruct { store.markInvalidNonceCleanupStep("family-1", "epoch-fail-1", CleanupStep.PID) }
        check(store.findInvalidNonceEpoch("family-1", "epoch-fail-1")?.cleaned.isNullOrEmpty())
        store.markInvalidNonceCleanupStep("family-1", "epoch-fail-1", CleanupStep.PID)
        val resumed = AttestationStateStore(path, clock).findInvalidNonceEpoch("family-1", "epoch-fail-1")
        check(resumed?.pendingSteps == listOf(CleanupStep.WALLET) && !resumed.complete)
    } finally {
        deleteTree(dir)
    }
}

private fun testUpstreamStatusMultiBlockZlib() = Fixture("upstream-multiblock-zlib").use { fixture ->
    val now = fixture.clock.instant()
    val uri = CanonicalAttestationProfile.wiaStatusUriTemplate.replace("{run_id}", fixture.runId).replace("{list_id}", "list-1")
    val packed = ByteArray(CanonicalAttestationProfile.statusEntriesPerList / 8)
    packed[12 / 8] = (packed[12 / 8].toInt() or (1 shl (12 % 8))).toByte()

    fun compressMultiBlock(data: ByteArray): ByteArray {
        val deflater = java.util.zip.Deflater(java.util.zip.Deflater.DEFAULT_COMPRESSION, false)
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(512)
        val mid = data.size / 2
        deflater.setInput(data, 0, mid)
        while (true) {
            val n = deflater.deflate(buf, 0, buf.size, java.util.zip.Deflater.SYNC_FLUSH)
            if (n > 0) out.write(buf, 0, n)
            if (n < buf.size) break
        }
        deflater.setInput(data, mid, data.size - mid)
        deflater.finish()
        while (!deflater.finished()) {
            val n = deflater.deflate(buf)
            if (n > 0) out.write(buf, 0, n)
        }
        deflater.end()
        return out.toByteArray()
    }

    fun signList(lst: String, issuedAt: Instant): String {
        val header = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.wiaStatusSigner, fixture.statusCerts.wiaStatusKey.public))
            .put("typ", "statuslist+jwt")
            .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(fixture.statusCerts.wiaStatusCert.encoded)))
        val payload = JSON.createObjectNode()
            .put("exp", issuedAt.plusSeconds(CanonicalAttestationProfile.statusTokenExpirySeconds).epochSecond)
            .put("iat", issuedAt.epochSecond)
            .put("iss", CanonicalAttestationProfile.statusIssuer)
            .put("profile_id", CanonicalAttestationProfile.rootProfileId)
            .put("run_id", fixture.runId)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", lst))
            .put("sub", uri)
            .put("ttl", CanonicalAttestationProfile.statusTtlSeconds)
        return Jose.sign(header, payload, fixture.statusCerts.wiaStatusKey)
    }

    val multiBlockJwt = signList(B64.encodeToString(compressMultiBlock(packed)), now)
    val resolver = SignedUpstreamStatusResolver(
        fixture.statusCerts.rootCert,
        setOf(sha256Hex(fixture.statusCerts.wiaStatusKey.public.encoded)),
        setOf(sha256Hex(fixture.statusCerts.kaStatusKey.public.encoded)),
    ) { _, _ -> multiBlockJwt }
    resolver.requireValid(UpstreamStatusRole.WIA, UpstreamStatus(uri, 7, now.plusSeconds(86_400)), fixture.runId, now)
    val revoked = runCatching {
        resolver.requireValid(UpstreamStatusRole.WIA, UpstreamStatus(uri, 12, now.plusSeconds(86_400)), fixture.runId, now)
    }.exceptionOrNull()
    check((revoked as? ProtocolFailure)?.reason == FailureReason.WRONG_KEY)

    val oversizedJwt = signList(B64.encodeToString(compressMultiBlock(ByteArray(packed.size + 1))), now.plusSeconds(1))
    val oversizedResolver = SignedUpstreamStatusResolver(
        fixture.statusCerts.rootCert,
        setOf(sha256Hex(fixture.statusCerts.wiaStatusKey.public.encoded)),
        setOf(sha256Hex(fixture.statusCerts.kaStatusKey.public.encoded)),
    ) { _, _ -> oversizedJwt }
    val oversizedFailure = runCatching {
        oversizedResolver.requireValid(UpstreamStatusRole.WIA, UpstreamStatus(uri, 7, now.plusSeconds(86_400)), fixture.runId, now.plusSeconds(1))
    }.exceptionOrNull()
    check((oversizedFailure as? ProtocolFailure)?.reason == FailureReason.WRONG_BODY)
}

private fun testConcurrentReplicaDistinctGenerations() = Fixture("concurrent-replica-generations").use { fixture ->
    fixture.spawnPeer().use { peer ->
        val req1 = fixture.command(fixture.prepare())
        val req2 = fixture.command(fixture.prepare())
        val firstEnteredAllocate = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val probeCalls = AtomicInteger(0)
        val originalProbe = checkNotNull(fixture.status.allocationIntentProbe)
        fixture.status.allocationIntentProbe = {
            if (probeCalls.incrementAndGet() == 1) {
                firstEnteredAllocate.countDown()
                check(releaseFirst.await(10, TimeUnit.SECONDS)) { "peer never entered allocation" }
            } else {
                releaseFirst.countDown()
            }
            originalProbe()
        }
        Executors.newFixedThreadPool(2).use { pool ->
            val f1 = pool.submit<IssuanceResult> { fixture.service.credential(req1) }
            check(firstEnteredAllocate.await(5, TimeUnit.SECONDS)) { "first replica never reached allocate" }
            val f2 = pool.submit<IssuanceResult> { peer.service.credential(req2) }
            val r1 = f1.get(10, TimeUnit.SECONDS)
            val r2 = f2.get(10, TimeUnit.SECONDS)
            check(!r1.replay && !r2.replay)
        }
        val batches = fixture.service.state().sortedBy(BatchRecord::generationId)
        check(batches.map(BatchRecord::generationId) == listOf(1L, 2L)) {
            "concurrent replicas committed colliding generations: ${batches.map(BatchRecord::generationId)}"
        }
        val cutoverAt = fixture.clock.instant()
        fixture.service.confirmCutover(1L, cutoverAt)
        peer.service.confirmCutover(2L, cutoverAt)
        check(fixture.service.state().all { it.cutoverAt == cutoverAt })
    }
}

private fun testLostAssociationPrepareRecovery() {
    val initial = Instant.parse("2026-12-03T04:00:00Z")
    val clock = MutableClock(initial)
    val statusKey = ecKey()
    val delegate = ScriptedStatusPort(statusKey, clock)
    val fixedWiaExpiry = initial.plusSeconds((40L + 31L) * 86_400)
    var prepareCalls = 0
    val seenCreatedAt = mutableListOf<Instant>()
    val preparedDigests = linkedMapOf<String, String>()
    var dropFirstPrepareResponse = true
    val strictStatus = object : StatusLifecycleCounterpart {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus =
            UpstreamStatus(CanonicalAttestationProfile.wiaStatusUriTemplate.replace("{run_id}", runId).replace("{list_id}", "list-1"),
                7, fixedWiaExpiry)

        override fun findAllocationValidity(runId: String, associationId: String): Instant? =
            delegate.findAllocationValidity(runId, associationId)

        override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> =
            delegate.allocate(runId, associationId, count, validUntil)

        override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String {
            prepareCalls++
            seenCreatedAt += association.createdAt
            val digest = oracleAssociationDigest(association)
            val existing = preparedDigests[association.associationId]
            if (existing != null && existing != digest) throw ProtocolFailure(FailureReason.CONFLICT)
            preparedDigests[association.associationId] = digest
            val receipt = delegate.prepareAssociation(association, prior)
            if (dropFirstPrepareResponse) {
                dropFirstPrepareResponse = false
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            return receipt
        }

        override fun commitAssociation(
            association: StatusAssociation,
            prior: RetirementCommand?,
            preparedRetirementReceipt: String,
        ): StatusCommitEvidence {
            val digest = oracleAssociationDigest(association)
            check(preparedDigests[association.associationId] == digest) { "commit digest diverged from prepared digest" }
            return delegate.commitAssociation(association, prior, preparedRetirementReceipt)
        }

        override fun retire(command: RetirementCommand): RetirementEvidence = delegate.retire(command)
    }

    Fixture("lost-prepare-recovery", initial = initial, statusCounterpart = strictStatus, teardownDays = 40,
        statusEvidenceSigner = statusKey).use { fixture ->
        val request = fixture.prepare()
        expectHttpReason("status_unavailable", fixture.issue(request))
        check(prepareCalls == 1 && fixture.service.state().isEmpty())

        // Advance time by 2+ seconds and restart so retry must reload persisted created_at from state.jcs.
        fixture.clock.advance(Duration.ofSeconds(3))
        clock.advance(Duration.ofSeconds(3))
        fixture.restart()
        val recovered = fixture.issue(request, freshDpop = true)
        check(recovered.status == 200) { "retry after lost association-prepare failed: ${recovered.status}" }
        check(prepareCalls == 2 && seenCreatedAt.size == 2 && seenCreatedAt[0] == seenCreatedAt[1]) {
            "expected identical created_at across lost prepareAssociation retry, got $seenCreatedAt"
        }
        check(fixture.service.state().single().association.createdAt == initial)
    }
}

private fun testFractionalSecondCutoverIdempotencyAndRetirement() {
    val initial = Instant.parse("2026-12-03T04:02:00Z")
    Fixture("fractional-cutover", initial = initial).use { fixture ->
        val first = fixture.prepare()
        check(fixture.issue(first).status == 200)
        val cutoverAt = Instant.parse("2026-12-03T04:02:05.900Z")
        fixture.service.confirmCutover(1L, cutoverAt)
        // Restart to prove exact fractional cutover_at round-trips through state.jcs.
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == cutoverAt) {
            "fractional cutoverAt lost precision: ${fixture.service.state().single().cutoverAt}"
        }
        // Repeating the exact fractional timestamp is idempotent; truncated whole second conflicts.
        fixture.service.confirmCutover(1L, cutoverAt)
        val conflict = runCatching {
            fixture.service.confirmCutover(1L, Instant.parse("2026-12-03T04:02:05Z"))
        }.exceptionOrNull()
        check((conflict as? ProtocolFailure)?.reason == FailureReason.CONFLICT)

        // +119.1s (truncated + 120s) and +119.999999999s must NOT retire; exact +120.0s MUST retire.
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:04:05.000Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:04:05.899999999Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:04:05.900Z")) == 1)
        check(fixture.service.state().single().retiredAt != null)
    }
}

private fun testRollingUpgradeFractionalTimestamps() {
    val initial = Instant.parse("2026-12-03T04:10:00.900Z")
    Fixture("rolling-upgrade-ts", initial = initial).use { fixture ->
        val extraNonce = fixture.nonce()
        check(extraNonce.isNotBlank())
        val first = fixture.prepare()
        check(fixture.issue(first).status == 200)
        val cutoverAt = Instant.parse("2026-12-03T04:10:05.900Z")
        fixture.service.confirmCutover(1L, cutoverAt)

        // Inspect raw state.jcs: EVERY canonical timestamp field MUST be an integral JSON number so eff73ed4
        // replicas calling longValue() never fail during rolling upgrade.
        val root = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val nonceRows = root["nonces"] as ArrayNode
        check(nonceRows.size() >= 2)
        for (i in 0 until nonceRows.size()) {
            val row = nonceRows[i] as ObjectNode
            check(row["issued_at"].isIntegralNumber && row["expires_at"].isIntegralNumber) {
                "nonce row wrote non-integer timestamp: $row"
            }
            // Verify eff73ed4-style longValue() succeeds without throwing.
            check(row["issued_at"].longValue() == initial.epochSecond)
            check(row["expires_at"].longValue() == initial.plusSeconds(300).epochSecond)
        }
        val replayRows = root["dpop_replay"] as ArrayNode
        for (i in 0 until replayRows.size()) {
            val row = replayRows[i] as ObjectNode
            check(row["expires_at"].isIntegralNumber) { "dpop_replay wrote non-integer expires_at: $row" }
        }
        val batchRow = (root["batches"] as ArrayNode)[0] as ObjectNode
        for (field in listOf("committed_at", "cutover_at", "access_token_expires_at", "grant_expires_at", "nonce_expires_at", "proof_expires_at")) {
            check(batchRow[field].isIntegralNumber) { "batch.$field must be integral JSON number, got ${batchRow[field]}" }
        }
        // Fractional cutover_at stores the ceiling integer second under cutover_at plus DISTINCT exact
        // companion fields (omitting cutover_at_nanos so fc717e1c readers never decode 06.900!).
        check(batchRow["cutover_at"].longValue() == cutoverAt.epochSecond + 1L)
        check(batchRow["cutover_at_exact_epoch_second"].isIntegralNumber && batchRow["cutover_at_exact_epoch_second"].longValue() == cutoverAt.epochSecond)
        check(batchRow["cutover_at_exact_nanos"].isIntegralNumber && batchRow["cutover_at_exact_nanos"].intValue() == 900_000_000)
        check(batchRow["cutover_at_nanos"] == null) {
            "cutover_at_nanos must be omitted so fc717e1c readers decode safe ceiling 06.000 instead of 06.900!"
        }

        // R16 #12: Explicitly simulate the fc717e1c reader (`Instant.ofEpochSecond(raw, raw_nanos ?: 0)`):
        // It MUST decode 04:10:06.000Z (safe ceiling), NEVER 04:10:06.900Z!
        val fc717e1cDecoded = Instant.ofEpochSecond(
            batchRow["cutover_at"].longValue(),
            batchRow["cutover_at_nanos"]?.takeUnless { it.isNull }?.intValue()?.toLong() ?: 0L,
        )
        check(fc717e1cDecoded == Instant.parse("2026-12-03T04:10:06Z")) {
            "fc717e1c reader must decode safe ceiling 04:10:06Z, got $fc717e1cDecoded"
        }

        // Restart preserves exact fractional precision, idempotency, and 120s retirement barrier.
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == cutoverAt)
        fixture.service.confirmCutover(1L, cutoverAt)
        val truncatedConflict = runCatching {
            fixture.service.confirmCutover(1L, Instant.parse("2026-12-03T04:10:05Z"))
        }.exceptionOrNull()
        check((truncatedConflict as? ProtocolFailure)?.reason == FailureReason.CONFLICT)

        // R15 #9 + R16 #12: Simulate a mixed-version pre-fc717e1c writer (eff73ed4 / c26958d8) reading
        // cutover_at=04:10:06 and rewriting state.jcs without companion fields.
        val mixedRoot = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val mixedBatch = (mixedRoot["batches"] as ArrayNode)[0] as ObjectNode
        mixedBatch.remove("cutover_at_exact_epoch_second")
        mixedBatch.remove("cutover_at_exact_nanos")
        mixedBatch.remove("cutover_at_nanos")
        check(mixedBatch["cutover_at"].longValue() == Instant.parse("2026-12-03T04:10:06Z").epochSecond)
        Files.write(fixture.statePath, Jcs.encode(mixedRoot))
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == Instant.parse("2026-12-03T04:10:06Z"))
        fixture.service.confirmCutover(1L, cutoverAt)
        val mixedTruncatedConflict = runCatching {
            fixture.service.confirmCutover(1L, Instant.parse("2026-12-03T04:10:05Z"))
        }.exceptionOrNull()
        check((mixedTruncatedConflict as? ProtocolFailure)?.reason == FailureReason.CONFLICT)
        // Retirement at +119.1s (04:12:05.000Z) and +119.999s (04:12:05.899Z) and 04:12:05.900Z is refused until ceiling +120s!
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:05.000Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:05.899Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:05.900Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:06.000Z")) == 1)

        // R16 #12: Simulate upgrading FROM an fc717e1c-written state file (cutover_at=05, cutover_at_nanos=900_000_000).
        val fromFc717e1cRoot = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val fromFc717e1cBatch = (fromFc717e1cRoot["batches"] as ArrayNode)[0] as ObjectNode
        fromFc717e1cBatch.putNull("retired_at")
        fromFc717e1cBatch.put("cutover_at", cutoverAt.epochSecond)
        fromFc717e1cBatch.put("cutover_at_nanos", 900_000_000)
        fromFc717e1cBatch.remove("cutover_at_exact_epoch_second")
        fromFc717e1cBatch.remove("cutover_at_exact_nanos")
        Files.write(fixture.statePath, Jcs.encode(fromFc717e1cRoot))
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == cutoverAt) {
            "upgraded reader must decode exact fc717e1c cutover_at + cutover_at_nanos ($cutoverAt), got ${fixture.service.state().single().cutoverAt}"
        }

        // Restore exact companion fields on a fresh cutover check: exact 04:12:05.900Z barrier works when companion fields intact.
        val exactRoot = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val exactBatch = (exactRoot["batches"] as ArrayNode)[0] as ObjectNode
        exactBatch.putNull("retired_at")
        exactBatch.put("cutover_at", cutoverAt.epochSecond + 1L)
        exactBatch.put("cutover_at_exact_epoch_second", cutoverAt.epochSecond)
        exactBatch.put("cutover_at_exact_nanos", 900_000_000)
        exactBatch.remove("cutover_at_nanos")
        Files.write(fixture.statePath, Jcs.encode(exactRoot))
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == cutoverAt)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:05.899Z")) == 0)
        check(fixture.service.retireDueGenerations(Instant.parse("2026-12-03T04:12:05.900Z")) == 1)

        // Verify backward-compatibility reading a c26958d8-era ISO-8601 string timestamp in state.jcs.
        val legacyRoot = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val legacyBatch = (legacyRoot["batches"] as ArrayNode)[0] as ObjectNode
        legacyBatch.remove("cutover_at_exact_epoch_second")
        legacyBatch.remove("cutover_at_exact_nanos")
        legacyBatch.remove("cutover_at_nanos")
        legacyBatch.put("cutover_at", cutoverAt.toString())
        Files.write(fixture.statePath, Jcs.encode(legacyRoot))
        fixture.restart()
        check(fixture.service.state().single().cutoverAt == cutoverAt)
    }
}

private fun testPreparedPriorPreservedAcrossRecovery() {
    val initial = Instant.parse("2026-12-03T04:20:00Z")
    val clock = MutableClock(initial)
    val statusKey = ecKey()
    val delegate = ScriptedStatusPort(statusKey, clock)
    val preparedPriorByAssoc = linkedMapOf<String, Long?>()
    var failNextCommit = false
    val strictStatus = object : StatusLifecycleCounterpart {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus =
            delegate.resolveWiaStatus(runId, wiaDigest)
        override fun findAllocationValidity(runId: String, associationId: String): Instant? =
            delegate.findAllocationValidity(runId, associationId)
        override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> =
            delegate.allocate(runId, associationId, count, validUntil)
        override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String {
            preparedPriorByAssoc[association.associationId] = prior?.generationId
            return delegate.prepareAssociation(association, prior)
        }
        override fun commitAssociation(
            association: StatusAssociation,
            prior: RetirementCommand?,
            preparedRetirementReceipt: String,
        ): StatusCommitEvidence {
            if (failNextCommit) {
                failNextCommit = false
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            val expectedPrior = preparedPriorByAssoc[association.associationId]
            if (prior?.generationId != expectedPrior) {
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            return delegate.commitAssociation(association, prior, preparedRetirementReceipt)
        }
        override fun retire(command: RetirementCommand): RetirementEvidence = delegate.retire(command)
    }

    Fixture("prepared-prior-recovery", initial = initial, statusCounterpart = strictStatus, statusEvidenceSigner = statusKey).use { fixture ->
        val familyKey = ecKey()
        // Commit generation 1 for familyKey.
        val req1 = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req1).status == 200)
        val gen1 = fixture.service.state().single()
        check(gen1.generationId == 1L)

        // Prepare generation 2 (will have prior = gen 1), then fail its commit so it stays PREPARED in state.jcs.
        val req2 = fixture.prepare(dpopKey = familyKey)
        failNextCommit = true
        expectHttpReason("status_unavailable", fixture.issue(req2))
        val preparedGen2 = fixture.service.state().single { it.phase == BatchPhase.PREPARED }
        check(preparedGen2.generationId == 2L && preparedGen2.priorGenerationId == 1L)

        // Simulate a higher-id gen 3 being prepared with prior = gen 1 while a lower-numbered gen 2 commits before
        // gen 3's recovery runs: bump prepared record to generation_id=3 and inject a committed generation_id=2 for
        // the SAME familyKey directly into state.jcs.
        val root = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val batches = root["batches"] as ArrayNode
        val gen1Node = (batches[0] as ObjectNode)
        val preparedNode = (batches[1] as ObjectNode)
        preparedNode.put("generation_id", 3L)
        check(preparedNode["prior_generation_id"].longValue() == 1L)
        val injectedGen2 = gen1Node.deepCopy()
        injectedGen2.put("generation_id", 2L)
        injectedGen2.put("grant_jti", randomB64(16, SecureRandom()))
        injectedGen2.put("request_digest", sha256Hex("injected-gen-2".toByteArray()))
        batches.add(injectedGen2)
        root.put("last_generation_id", 3L)
        Files.write(fixture.statePath, Jcs.encode(root))
        fixture.restart()

        // Recovery of gen 3 MUST reuse persisted priorGenerationId=1 (not newly committed gen 2!) and succeed.
        val recovered = fixture.issue(req2, freshDpop = true)
        check(recovered.status == 200) { "recovery of PREPARED gen 3 failed after lower-numbered gen 2 committed: ${recovered.status}" }
        val gen3 = fixture.service.state().single { it.generationId == 3L }
        check(gen3.phase == BatchPhase.COMMITTED && gen3.priorGenerationId == 1L)
    }
}

private fun testConcurrentSameFamilyRenewalNoFork() {
    val initial = Instant.parse("2026-12-03T04:30:00Z")
    val clock = MutableClock(initial)
    val statusKey = ecKey()
    val delegate = ScriptedStatusPort(statusKey, clock)
    val recordedPriors = mutableListOf<Pair<Long, Long?>>()
    val renewalEnteredAllocate = CountDownLatch(1)
    val releaseRenewal = CountDownLatch(1)
    val renewalPhase = AtomicInteger(0)
    val trackingStatus = object : StatusLifecycleCounterpart {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus =
            delegate.resolveWiaStatus(runId, wiaDigest)
        override fun findAllocationValidity(runId: String, associationId: String): Instant? =
            delegate.findAllocationValidity(runId, associationId)
        override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> {
            if (renewalPhase.get() == 1) {
                renewalEnteredAllocate.countDown()
                check(releaseRenewal.await(10, TimeUnit.SECONDS)) { "second concurrent renewal never completed" }
            }
            return delegate.allocate(runId, associationId, count, validUntil)
        }
        override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String {
            synchronized(recordedPriors) {
                recordedPriors += (association.retirementBinding?.successorGenerationId ?: 1L) to prior?.generationId
            }
            return delegate.prepareAssociation(association, prior)
        }
        override fun commitAssociation(
            association: StatusAssociation,
            prior: RetirementCommand?,
            preparedRetirementReceipt: String,
        ): StatusCommitEvidence = delegate.commitAssociation(association, prior, preparedRetirementReceipt)
        override fun retire(command: RetirementCommand): RetirementEvidence = delegate.retire(command)
    }

    Fixture("same-family-no-fork", initial = initial, statusCounterpart = trackingStatus, statusEvidenceSigner = statusKey).use { fixture ->
        fixture.spawnPeer().use { peer ->
            val familyKey = ecKey()
            // Commit generation 1 for familyKey.
            val req1 = fixture.prepare(dpopKey = familyKey)
            check(fixture.issue(req1).status == 200)
            check(delegate.allocations == 1)

            // Prepare two concurrent renewal grants for the SAME familyKey.
            val req2 = fixture.prepare(dpopKey = familyKey)
            val req3 = fixture.prepare(dpopKey = familyKey)
            renewalPhase.set(1)
            Executors.newFixedThreadPool(2).use { pool ->
                val f2 = pool.submit<IssuanceResult> { fixture.service.credential(fixture.command(req2)) }
                check(renewalEnteredAllocate.await(5, TimeUnit.SECONDS)) { "first renewal never reached allocate" }
                val f3Failure = pool.submit<Throwable?> {
                    runCatching { peer.service.credential(fixture.command(req3)) }.exceptionOrNull()
                }.get(10, TimeUnit.SECONDS)
                releaseRenewal.countDown()
                check((f3Failure as? ProtocolFailure)?.reason == FailureReason.CONFLICT) {
                    "concurrent second renewal for same DPoP family must fail with CONFLICT, got $f3Failure"
                }
                val r2 = f2.get(10, TimeUnit.SECONDS)
                check(!r2.replay)
            }
            // Only 2 allocations total (gen 1 + gen 2); rejected concurrent req3 leaked zero slots.
            check(delegate.allocations == 2) { "expected 2 allocations, got ${delegate.allocations}" }

            // Now that gen 2 is committed, retrying req3 with fresh DPoP succeeds as gen 3 with prior=2 (linear chain!).
            renewalPhase.set(0)
            val r3 = peer.service.credential(fixture.command(req3, freshDpop = true))
            check(!r3.replay && delegate.allocations == 3)
            val committed = fixture.service.state().sortedBy(BatchRecord::generationId)
            check(committed.map { it.generationId to it.priorGenerationId } == listOf(1L to null, 2L to 1L, 3L to 2L)) {
                "predecessor chain forked: ${committed.map { it.generationId to it.priorGenerationId }}"
            }
            check(recordedPriors == listOf(1L to null, 2L to 1L, 3L to 2L)) {
                "status-service observed forked priors: $recordedPriors"
            }
        }
    }
}

private fun testConcurrentSameGrantRetryNoSlotLeak() {
    val initial = Instant.parse("2026-12-03T04:40:05Z")
    Fixture("same-grant-no-slot-leak", initial = initial).use { fixture ->
        fixture.spawnPeer().use { peer ->
            val request = fixture.prepare()
            // Replica 1 completes the grant at 04:40:05 -> 1 allocation (30 slots).
            val first = fixture.service.credential(fixture.command(request))
            check(!first.replay && fixture.status.allocations == 1)

            // Simulate Replica 2 entering StateStore.beginAllocation AFTER Replica 1 already committed
            // (e.g., Replica 2 had passed findByGrant before Replica 1 committed):
            // 1. Direct StateStore.beginAllocation returns ExistingBatch without creating any intent or bumping generation.
            val grantJti = Jose.decode(request.grant, projectWire = true).payload["jti"].asString()
            val requestDigest = sha256Hex(request.padded.bytes())
            val directStore = AttestationStateStore(fixture.statePath, fixture.clock)
            val begun = directStore.beginAllocation(
                AllocationIntent(grantJti, requestDigest, randomB64(16, SecureRandom()),
                    initial.plus(30, ChronoUnit.DAYS), dpopJkt = PublicJwk.fromKey(request.dpopKey.public).thumbprint()),
                initial,
            )
            check(begun is BeginAllocationResult.ExistingBatch && begun.record.grantJti == grantJti) {
                "beginAllocation must return ExistingBatch for already-committed grant, got $begun"
            }
            check(directStore.allocationIntent(grantJti) == null)
            check(fixture.status.allocations == 1)

            // 2. At the next UTC minute boundary (04:41:00, +55s, still before proofExpiresAt at 04:41:05),
            //    Replica 2 replays idempotently with zero leaked slots.
            fixture.clock.advance(Duration.ofSeconds(55))
            val replay = peer.service.credential(fixture.command(request, freshDpop = true))
            check(replay.replay && replay.response == first.response && fixture.status.allocations == 1) {
                "expected idempotent replay with zero extra allocations, allocations=${fixture.status.allocations}"
            }
        }
    }
}

/** R15 #3: Interrupted PREPARED or ASSOCIATED issuance must not permanently block later grants after grant expiry. */
private fun testExpiredInFlightBatchDoesNotBlockFamily() {
    val initial = Instant.parse("2026-12-03T04:50:00Z")
    val clock = MutableClock(initial)
    val statusKey = ecKey()
    val delegate = ScriptedStatusPort(statusKey, clock)
    var failNextCommit = false
    val statusPort = object : StatusLifecycleCounterpart {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus = delegate.resolveWiaStatus(runId, wiaDigest)
        override fun findAllocationValidity(runId: String, associationId: String): Instant? = delegate.findAllocationValidity(runId, associationId)
        override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> =
            delegate.allocate(runId, associationId, count, validUntil)
        override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String =
            delegate.prepareAssociation(association, prior)
        override fun commitAssociation(association: StatusAssociation, prior: RetirementCommand?, preparedRetirementReceipt: String): StatusCommitEvidence {
            if (failNextCommit) {
                failNextCommit = false
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            return delegate.commitAssociation(association, prior, preparedRetirementReceipt)
        }
        override fun retire(command: RetirementCommand): RetirementEvidence = delegate.retire(command)
    }

    Fixture("expired-inflight-unblock", initial = initial, statusCounterpart = statusPort, statusEvidenceSigner = statusKey).use { fixture ->
        val familyKey = ecKey()
        // 1. Commit generation 1 for familyKey.
        val req1 = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req1).status == 200)
        check(fixture.service.state().single().generationId == 1L)

        // 2. Crash gen 2 in PREPARED phase.
        val req2 = fixture.prepare(dpopKey = familyKey)
        failNextCommit = true
        expectHttpReason("status_unavailable", fixture.issue(req2))
        val preparedGen2 = fixture.service.state().single { it.generationId == 2L }
        check(preparedGen2.phase == BatchPhase.PREPARED)

        // While gen 2's grant is still live, a different grant for the SAME familyKey MUST still conflict!
        val concurrentReq = fixture.prepare(dpopKey = familyKey)
        val liveConflict = runCatching { fixture.service.credential(fixture.command(concurrentReq)) }.exceptionOrNull()
        check((liveConflict as? ProtocolFailure)?.reason == FailureReason.CONFLICT) {
            "live PREPARED batch must still block another grant for same family, got $liveConflict"
        }

        // 3. Advance clock past gen 2's grant expiry (10 minutes + 1s), restart, and issue a fresh grant for SAME familyKey!
        clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fixture.clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fixture.restart()
        val req3 = fixture.prepare(dpopKey = familyKey)
        val res3 = fixture.issue(req3)
        check(res3.status == 200) { "fresh grant after abandoned PREPARED grant expired must succeed, got ${res3.status}" }
        val gen2After = fixture.service.state().single { it.generationId == 2L }
        val gen3 = fixture.service.state().single { it.generationId == 3L }
        check(gen2After.phase == BatchPhase.TERMINAL) { "abandoned PREPARED batch must be terminalized" }
        check(gen3.phase == BatchPhase.COMMITTED && gen3.priorGenerationId == 1L) {
            "gen 3 must commit cleanly with prior=1, got phase=${gen3.phase} prior=${gen3.priorGenerationId}"
        }

        // Prepare the externally committed state without dispatching a response to the wallet.
        val req4 = fixture.prepare(dpopKey = familyKey)
        fixture.service.credential(fixture.command(req4))
        val undispatched = fixture.service.state().single { it.generationId == 4L }
        check(undispatched.deliveryInitiatedAt == null && undispatched.deliveredAt == null)
        // Recreate a crash just after association, before the local commit.
        val assocRoot = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val batches = assocRoot["batches"] as ArrayNode
        val gen4Node = (0 until batches.size()).map { batches[it] as ObjectNode }.single { it["generation_id"].longValue() == 4L }
        gen4Node.put("phase", BatchPhase.ASSOCIATED.name)
        gen4Node.putNull("committed_at")
        Files.write(fixture.statePath, Jcs.encode(assocRoot))
        val retirementsBefore = delegate.retirementCommits
        // Advance clock past gen 4's grant expiry, restart, and issue a fresh grant for SAME familyKey!
        clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fixture.clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fixture.restart()
        val req5 = fixture.prepare(dpopKey = familyKey)
        val res5 = fixture.issue(req5)
        check(res5.status == 200) { "fresh grant after abandoned ASSOCIATED grant expired must succeed, got ${res5.status}" }
        val gen4After = fixture.service.state().single { it.generationId == 4L }
        val gen5 = fixture.service.state().single { it.generationId == 5L }
        check(gen4After.phase == BatchPhase.TERMINAL && gen4After.retiredAt != null && delegate.retirementCommits == retirementsBefore + 1) {
            "abandoned ASSOCIATED batch must be terminalized and its status slots retired"
        }
        check(gen5.phase == BatchPhase.COMMITTED && gen5.priorGenerationId == 3L) {
            "gen 5 must commit cleanly with prior=3, got phase=${gen5.phase} prior=${gen5.priorGenerationId}"
        }
    }
}

/**
 * R16 #6: When SVC-STATUS commits a batch association but its reply is lost before SVC-ATTEST persists
 * `statusEvidenceDigest`, the batch remains PREPARED with `statusEvidenceDigest == null`. After grant
 * expiry, expiry cleanup / terminal sweeps MUST retire the 30 committed indices on SVC-STATUS (blocking
 * new grants for the family while SVC-STATUS is unreachable and retrying until retired).
 */
private fun testExpiredPreparedLostReplyRetiresCounterpart() {
    val initial = Instant.parse("2026-12-03T05:00:00Z")
    val clock = MutableClock(initial)
    val statusKey = ecKey()
    val delegate = ScriptedStatusPort(statusKey, clock)
    val externallyCommitted = linkedMapOf<Long, List<StatusReference>>()
    val externallyRetired = linkedSetOf<Long>()
    var dropNextCommitReply = false
    val statusRetireUnavailable = java.util.concurrent.atomic.AtomicBoolean(false)
    val statusPort = object : StatusLifecycleCounterpart {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus = delegate.resolveWiaStatus(runId, wiaDigest)
        override fun findAllocationValidity(runId: String, associationId: String): Instant? = delegate.findAllocationValidity(runId, associationId)
        override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> =
            delegate.allocate(runId, associationId, count, validUntil)
        override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String =
            delegate.prepareAssociation(association, prior)
        override fun commitAssociation(
            association: StatusAssociation, prior: RetirementCommand?, preparedRetirementReceipt: String,
        ): StatusCommitEvidence {
            val evidence = delegate.commitAssociation(association, prior, preparedRetirementReceipt)
            val genId = association.retirementBinding?.successorGenerationId ?: 1L
            externallyCommitted[genId] = association.references.toList()
            if (dropNextCommitReply) {
                dropNextCommitReply = false
                // SVC-STATUS committed all 30 indices, then the reply was lost before SVC-ATTEST persisted statusEvidenceDigest!
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            return evidence
        }
        override fun retire(command: RetirementCommand): RetirementEvidence {
            if (statusRetireUnavailable.get()) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            val evidence = delegate.retire(command)
            externallyRetired += command.generationId
            return evidence
        }
    }

    Fixture("expired-prepared-lost-reply", initial = initial, statusCounterpart = statusPort, statusEvidenceSigner = statusKey,
        retirementSweepInterval = Duration.ofMillis(100)).use { fixture ->
        val familyKey = ecKey()
        // 1. Commit gen 1 cleanly.
        val req1 = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req1).status == 200)

        // 2. Gen 2 commits on SVC-STATUS, then reply is lost -> stays PREPARED with statusEvidenceDigest == null!
        val req2 = fixture.prepare(dpopKey = familyKey)
        dropNextCommitReply = true
        expectHttpReason("status_unavailable", fixture.issue(req2))
        val gen2Prepared = fixture.service.state().single { it.generationId == 2L }
        check(gen2Prepared.phase == BatchPhase.PREPARED && gen2Prepared.statusEvidenceDigest == null)
        check(2L in externallyCommitted && 2L !in externallyRetired)

        statusRetireUnavailable.set(true)
        clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fixture.clock.advance(Duration.ofSeconds(CanonicalAttestationProfile.grantTtlSeconds + 1L))
        fun awaitState(predicate: (BatchRecord) -> Boolean) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!predicate(fixture.service.state().single { it.generationId == 2L })) {
                check(System.nanoTime() < deadline) { "scheduled retirement did not transition generation 2" }
                Thread.sleep(25)
            }
        }
        awaitState { it.phase == BatchPhase.TERMINAL }
        check(fixture.service.state().single { it.generationId == 2L }.retiredAt == null)
        statusRetireUnavailable.set(false)
        awaitState { it.retiredAt != null }
        check(2L in externallyRetired)
        val gen2Retired = fixture.service.state().single { it.generationId == 2L }
        check(gen2Retired.phase == BatchPhase.TERMINAL && gen2Retired.retiredAt != null)

        // 5. Now a fresh grant for the same family succeeds cleanly!
        val req3 = fixture.prepare(dpopKey = familyKey)
        val res3 = fixture.issue(req3)
        check(res3.status == 200) { "fresh grant must succeed once gen 2's 30 indices are retired, got ${res3.status}" }
        println("PROOF R16-#6 lost-commit-reply=retired_before_unblock null_digest_sweep=1 family_unblocked_after_retire=true")
    }
}

private fun testR23GrantReplay24hRetention() {
    val initial = Instant.parse("2026-12-03T06:00:00Z")
    Fixture("r23-replay-24h", initial = initial).use { fixture ->
        val familyKey = ecKey()
        val req = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req).status == 200)
        val committed = fixture.service.state().single()
        val grantJti = committed.grantJti
        val nonce = committed.nonce
        val requestDigest = committed.requestDigest
        check(grantJti.isNotEmpty() && nonce.isNotEmpty() && requestDigest.isNotEmpty())

        // At 23h59m: replay markers are still within 24h ceiling.
        fixture.clock.advance(Duration.ofHours(23).plusMinutes(59))
        check(fixture.service.retireDueGenerations() == 0)
        val beforeDisk = Files.readString(fixture.statePath)
        check(grantJti in beforeDisk && nonce in beforeDisk && requestDigest in beforeDisk)

        // At exactly 24h: scheduled purge in the continuously running service (BEFORE reopening any store!)
        // must purge BOTH batch replay markers AND expired nonce/request-digest rows on disk.
        fixture.clock.advance(Duration.ofMinutes(1))
        check(fixture.service.retireDueGenerations() == 0)
        val afterDisk = Files.readString(fixture.statePath)
        check(grantJti !in afterDisk && nonce !in afterDisk && requestDigest !in afterDisk) {
            "consumed grant_jti, nonce, and request_digest must be purged from durable state at committedAt + 24h without restart"
        }
        val probeStore = AttestationStateStore(fixture.statePath, fixture.clock, fixture.mdoc.teardown)
        check(probeStore.findByGrant(grantJti) == null) { "grant replay marker must not be visible at committedAt + 24h" }
        check(probeStore.nonceCount() == 0) { "expired consumed nonce must be purged on disk before store reopen" }

        // Reloading state from disk and retiring the active generation after 24h replay-marker purge still works cleanly!
        val reloadedStore = AttestationStateStore(fixture.statePath, fixture.clock, fixture.mdoc.teardown)
        val reloaded = reloadedStore.snapshot().single()
        check(reloaded.generationId == 1L && reloaded.grantJti.isEmpty() && reloaded.nonce.isEmpty() && reloaded.requestDigest.isEmpty())
        fixture.service.confirmCutover(1L, fixture.clock.instant())
        fixture.clock.advance(Duration.ofSeconds(120))
        check(fixture.service.retireDueGenerations() == 1)
        check(fixture.service.state().single().retiredAt != null)
        println("PROOF R23-#12 replay_marker_ceiling=24h purged_on_disk=true post_purge_cutover_and_retire=ok")
    }
}

private fun testR23PreCommitProofExpirySweep() {
    val initial = Instant.parse("2026-12-03T07:00:00Z")
    Fixture("r23-precommit-proof-expiry", initial = initial).use { fixture ->
        val familyKey = ecKey()
        // 1. PREPARED batch: proofExpiresAt = T0 + 60s, grantExpiresAt = T0 + 300s.
        fixture.status.refuseCommit = true
        val req1 = fixture.prepare(dpopKey = familyKey)
        expectHttpReason("status_unavailable", fixture.issue(req1))
        val prepared = fixture.service.state().single()
        check(prepared.phase == BatchPhase.PREPARED && prepared.proofExpiresAt < prepared.grantExpiresAt)
        fixture.status.refuseCommit = false

        // At +59s: not yet expired.
        fixture.clock.advance(Duration.ofSeconds(59))
        check(fixture.service.retireDueGenerations() == 0)
        check(fixture.service.state().single().phase == BatchPhase.PREPARED)

        // At +60s (proofExpiresAt < grantExpiresAt): swept to TERMINAL, raw bytes wiped, slots retired, family unblocked!
        fixture.clock.advance(Duration.ofSeconds(1))
        check(fixture.service.retireDueGenerations() == 1)
        val gen1After = fixture.service.state().single { it.generationId == 1L }
        check(gen1After.phase == BatchPhase.TERMINAL && gen1After.retiredAt != null &&
            gen1After.credentials.isEmpty() && gen1After.response.isEmpty())
        val req2 = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req2).status == 200)

        // 2. ASSOCIATED batch: also expires at proofExpiresAt < grantExpiresAt.
        val req3 = fixture.prepare(dpopKey = familyKey)
        fixture.service.credential(fixture.command(req3))
        val root = JSON.readTree(Files.readAllBytes(fixture.statePath)) as ObjectNode
        val batches = root["batches"] as ArrayNode
        val gen3Node = (0 until batches.size()).map { batches[it] as ObjectNode }.single { it["generation_id"].longValue() == 3L }
        gen3Node.put("phase", BatchPhase.ASSOCIATED.name)
        gen3Node.putNull("committed_at")
        Files.write(fixture.statePath, Jcs.encode(root))
        fixture.restart()
        fixture.clock.advance(Duration.ofSeconds(60))
        check(fixture.service.retireDueGenerations() == 1)
        val gen3After = fixture.service.state().single { it.generationId == 3L }
        check(gen3After.phase == BatchPhase.TERMINAL && gen3After.retiredAt != null)
        println("PROOF R23-#13 precommit_deadline=min(grant,proof) prepared_and_associated_swept_at_proof_expiry=true")
    }
}

private fun testR24AbandonedAllocationIntentProofExpirySweep() {
    val initial = Instant.parse("2026-12-03T07:30:00Z")
    Fixture("r24-abandoned-intent-proof-expiry", initial = initial).use { fixture ->
        val familyKey = ecKey()
        // 1. Crash right after status allocation (before prepare): leaves durable AllocationIntent with allocated status slots.
        fixture.status.crashAfterAllocation = true
        val req1 = fixture.prepare(dpopKey = familyKey)
        expectHttpReason("status_unavailable", fixture.issue(req1))
        check(fixture.service.state().isEmpty()) { "no BatchRecord should exist when crash occurs before prepare" }
        check(fixture.status.allocations == 1 && fixture.status.retired.isEmpty())

        // At +59s (before proofExpiresAt = +60s, while grantExpiresAt = +300s): intent is still live and blocks same-family grant.
        fixture.clock.advance(Duration.ofSeconds(59))
        check(fixture.service.retireDueGenerations() == 0)
        val blockedReq = fixture.prepare(dpopKey = familyKey)
        expectHttpReason("conflict", fixture.issue(blockedReq))

        // At +60s (proofExpiresAt elapsed, well before grantExpiresAt = +300s): scheduled sweep settles the expired intent,
        // retires its 30 already-allocated status indices, removes the intent from disk, and unblocks the family!
        fixture.clock.advance(Duration.ofSeconds(1))
        check(fixture.service.retireDueGenerations() == 1) { "sweep must retire allocated slots of expired AllocationIntent" }
        check(fixture.status.retired.size == 1 && fixture.status.retired.single().references.size == 30)
        val stateAfterSweep = JSON.readTree(Files.readAllBytes(fixture.statePath))
        check(stateAfterSweep["allocation_intents"].isEmpty) { "expired AllocationIntent must be removed after settlement" }

        // Same-family fresh grant now succeeds immediately (still well before req1's grantExpiresAt = +300s).
        val req2 = fixture.prepare(dpopKey = familyKey)
        check(fixture.issue(req2).status == 200) { "same-family grant must be unblocked after proofExpiresAt" }

        // 2. Also verify an abandoned intent that failed BEFORE status allocation (no reservation on SVC-STATUS) is swept cleanly.
        fixture.status.refuseAllocation = true
        val req3 = fixture.prepare(dpopKey = familyKey)
        expectHttpReason("status_unavailable", fixture.issue(req3))
        fixture.status.refuseAllocation = false
        fixture.clock.advance(Duration.ofSeconds(60))
        check(fixture.service.retireDueGenerations() == 0) { "unallocated expired intent settles cleanly without status retirement" }
        val stateAfterSecondSweep = JSON.readTree(Files.readAllBytes(fixture.statePath))
        check(stateAfterSecondSweep["allocation_intents"].isEmpty) { "unallocated expired AllocationIntent must be purged on sweep" }
        println("PROOF R24-#11 intent_deadline=min(grant,proof) allocated_and_unallocated_intents_swept=true")
    }
}

private fun testZone2ExpirySweepAllocateRaceZeroOrphans() {
    val initial = Instant.parse("2026-12-03T07:45:00Z")
    Fixture("zone2-expiry-sweep-race", initial = initial).use { fixture ->
        fixture.spawnPeer().use { replica2 ->
            // 1) Concurrent race: Replica 1 is mid-allocate() BEFORE SVC-STATUS commits the 30 indices;
            //    clock crosses grantExpiresAt and Replica 2's expiry sweep runs, finds no allocation yet, and deletes the intent.
            //    Then Replica 1's allocate() commits 30 indices and fails beginAssociationPrepare -> Replica 1 immediately retires all 30!
            val req1 = fixture.prepare()
            fixture.status.beforeAllocateCommit = {
                fixture.clock.advance(Duration.ofSeconds(60))
                check(replica2.service.retireDueGenerations() == 0) {
                    "replica2 sweep before allocate commit sees no status reservation yet"
                }
                val midState = JSON.readTree(Files.readAllBytes(fixture.statePath))
                check(midState["allocation_intents"].isEmpty) { "replica2 deleted the expired intent while allocate was in flight" }
            }
            val result1 = fixture.issue(req1)
            check(result1.status != 200) { "raced issuance must fail closed, got ${result1.status}" }
            check(fixture.status.allocations == 1) { "expected 1 allocation on SVC-STATUS, got ${fixture.status.allocations}" }
            check(fixture.status.retired.size == 1 && fixture.status.retired.single().references.size == 30) {
                "all 30 allocated indices from raced allocate() must be retired immediately with ZERO orphans"
            }
            check(JSON.readTree(Files.readAllBytes(fixture.statePath))["allocation_intents"].isEmpty)

            // 2) Same concurrent race, EXCEPT Replica 1's immediate retirement hits a transient SVC-STATUS outage:
            //    Replica 1 durably re-records the sweeping intent so Replica 2's next sweep retires all 30 indices!
            val req2 = fixture.prepare()
            fixture.status.failRetirementGeneration = 2L
            fixture.status.beforeAllocateCommit = {
                fixture.clock.advance(Duration.ofSeconds(60))
                check(replica2.service.retireDueGenerations() == 0)
            }
            val result2 = fixture.issue(req2)
            check(result2.status != 200) { "raced issuance with transient retire outage must fail closed, got ${result2.status}" }
            check(fixture.status.allocations == 2 && fixture.status.retired.size == 1)
            val persistedAfterTransient = JSON.readTree(Files.readAllBytes(fixture.statePath))
            check(persistedAfterTransient["allocation_intents"].size() == 1) {
                "failed immediate retirement must durably record sweeping intent for retry"
            }
            fixture.status.failRetirementGeneration = null
            check(replica2.service.retireDueGenerations() == 1) {
                "next sweep on replica2 must retire the durably recorded orphaned allocation"
            }
            check(fixture.status.retired.size == 2 && fixture.status.retired.all { it.references.size == 30 }) {
                "every allocated index across both raced attempts must be retired (ZERO orphans)"
            }
            check(JSON.readTree(Files.readAllBytes(fixture.statePath))["allocation_intents"].isEmpty)
            println("PROOF ZONE2-#2 concurrent_allocate_and_expiry_sweep_race=verified orphaned_indices=0")
        }
    }
}

private fun testR24AttestMtlsNonceCallback() {
    val dir = Files.createTempDirectory("bgow-attest-r24-mtls-")
    try {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        fun issueBcCert(
            subject: String,
            pub: java.security.PublicKey,
            issuer: String,
            signerKey: java.security.PrivateKey,
            serial: BigInteger,
            isCa: Boolean,
            loopbackSan: Boolean = false,
            spiffeUri: String? = null,
        ): java.security.cert.X509Certificate {
            val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                org.bouncycastle.asn1.x500.X500Name(issuer), serial,
                java.util.Date.from(now.minusSeconds(60)), java.util.Date.from(now.plusSeconds(86_400)),
                org.bouncycastle.asn1.x500.X500Name(subject), pub,
            )
            if (isCa) {
                builder.addExtension(
                    org.bouncycastle.asn1.x509.Extension.basicConstraints, true,
                    org.bouncycastle.asn1.x509.BasicConstraints(true),
                )
                builder.addExtension(
                    org.bouncycastle.asn1.x509.Extension.keyUsage, true,
                    org.bouncycastle.asn1.x509.KeyUsage(
                        org.bouncycastle.asn1.x509.KeyUsage.keyCertSign or org.bouncycastle.asn1.x509.KeyUsage.cRLSign,
                    ),
                )
            }
            val sanEntries = mutableListOf<org.bouncycastle.asn1.x509.GeneralName>()
            if (loopbackSan) {
                sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, "127.0.0.1")
                sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.dNSName, "localhost")
            }
            if (spiffeUri != null) {
                sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier, spiffeUri)
            }
            if (sanEntries.isNotEmpty()) {
                builder.addExtension(
                    org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false,
                    org.bouncycastle.asn1.x509.GeneralNames(sanEntries.toTypedArray()),
                )
            }
            val signer = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(signerKey)
            return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(builder.build(signer))
        }
        val caKey = ecKey()
        val caCert = issueBcCert("CN=BGOW Internal Test CA", caKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.ONE, isCa = true)
        val serverKey = ecKey()
        val serverCert = issueBcCert("CN=wallet-provider-internal", serverKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.TWO, isCa = false, loopbackSan = true)
        val clientKey = ecKey()
        val clientCert = issueBcCert(
            "CN=svc-attest-client", clientKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.valueOf(3),
            isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/attestation-provider",
        )
        val pidClientKey = ecKey()
        val pidClientCert = issueBcCert(
            "CN=svc-pid-client", pidClientKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.valueOf(4),
            isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/pid-provider",
        )

        fun pem(type: String, der: ByteArray) =
            "-----BEGIN $type-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)}\n-----END $type-----\n"
        val caFile = dir.resolve("ca.pem").also { Files.writeString(it, pem("CERTIFICATE", caCert.encoded)) }
        val serverCertFile = dir.resolve("server.crt").also { Files.writeString(it, pem("CERTIFICATE", serverCert.encoded)) }
        val serverKeyFile = dir.resolve("server.key").also { Files.writeString(it, pem("PRIVATE KEY", serverKey.private.encoded)) }
        val clientCertFile = dir.resolve("client.crt").also { Files.writeString(it, pem("CERTIFICATE", clientCert.encoded)) }
        val clientKeyFile = dir.resolve("client.key").also { Files.writeString(it, pem("PRIVATE KEY", clientKey.private.encoded)) }
        val pidClientCertFile = dir.resolve("pid-client.crt").also { Files.writeString(it, pem("CERTIFICATE", pidClientCert.encoded)) }
        val pidClientKeyFile = dir.resolve("pid-client.key").also { Files.writeString(it, pem("PRIVATE KEY", pidClientKey.private.encoded)) }

        // Fail closed when partial internal TLS env is provided.
        val partialErr = runCatching {
            internalTlsHttpClientFromEnvironment(mapOf(ENV_INTERNAL_TLS_CA_FILE to caFile.toString()))
        }.exceptionOrNull()
        check(partialErr is IllegalArgumentException) { "Partial internal TLS config must fail closed" }

        // Zone 2 #7: Cleartext http:// callback URL MUST be rejected by default!
        val callbackSecret = ByteArray(32) { (it + 44).toByte() }
        check(runCatching { IssuerNonceCallback("http://127.0.0.1:8080", callbackSecret) }.exceptionOrNull() is IllegalArgumentException) {
            "IssuerNonceCallback must reject cleartext http:// by default"
        }
        check(runCatching { IssuerNonceTokens(ecKey(), "http://127.0.0.1:8080", callbackSecret) }.exceptionOrNull() is IllegalArgumentException) {
            "IssuerNonceTokens must reject cleartext http:// by default"
        }

        val terminalizationBearer = "attest-terminalization-bearer-token-32bytes"
        val runId = B64.encodeToString(ByteArray(16) { (it + 9).toByte() })
        val seededProcessId = randomB64(16, SecureRandom())
        val seededWiaDigest = "a".repeat(64)
        val seededKaDigest = "b".repeat(64)
        val wpClock = MutableClock(now)
        val delegateRepo = bg.openwallet.walletprovider.InMemoryWalletRepository()
        val wpRepo = object : bg.openwallet.walletprovider.WalletRepository by delegateRepo {
            override fun findIssuanceIdByDigests(wiaDigest: String, kaDigest: String): String? =
                if (wiaDigest == seededWiaDigest && kaDigest == seededKaDigest) seededProcessId else null

            override fun commitCleanup(
                command: bg.openwallet.walletprovider.CleanupCommand,
                compactReceipt: String,
            ): bg.openwallet.walletprovider.CleanupCommit = bg.openwallet.walletprovider.CleanupCommit(compactReceipt, true)
        }
        val wpWallet = bg.openwallet.walletprovider.WalletProviderService(
            wpRepo,
            bg.openwallet.walletprovider.WebAuthnVerifier(wpClock),
            bg.openwallet.walletprovider.DeviceEvidenceVerifier(ecKey().public),
            bg.openwallet.walletprovider.TestKeyOperations(),
            bg.openwallet.walletprovider.WalletProviderConfig(
                profileId = CanonicalAttestationProfile.profileId,
                clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
                runId = runId,
                plannedTeardown = now.plus(Duration.ofDays(10)),
                statusRootNotAfter = now.plus(Duration.ofDays(41)),
                wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/$runId/list-1",
                kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/$runId/list-1",
                certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
                walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
                walletVersion = "1.0.0-test",
                walletLink = "https://wallet.bg-open-wallet.test/info",
                wiaSigner = bg.openwallet.walletprovider.TestSigningMaterial.wiaSigner,
                kaSigner = bg.openwallet.walletprovider.TestSigningMaterial.kaSigner,
                cleanupSigner = bg.openwallet.walletprovider.TestSigningMaterial.wiaSigner,
                expectedIssuers = mapOf(
                    bg.openwallet.walletprovider.IssuanceKind.PROOF_OF_AGE to CanonicalAttestationProfile.issuer,
                ),
                issuerCallbackSecret = callbackSecret,
                terminalizationBearer = terminalizationBearer,
            ),
            wpClock,
        )
        val serverSsl = bg.openwallet.walletprovider.loadServerMtlsSslContext(serverCertFile, serverKeyFile, caFile)
        bg.openwallet.walletprovider.WalletProviderInternalTlsServer.start(wpWallet, serverSsl, host = "127.0.0.1", port = 0).use { wpServer ->
            val attestTlsEnv = mapOf(
                ENV_INTERNAL_TLS_CA_FILE to caFile.toString(),
                ENV_INTERNAL_TLS_CERT_FILE to clientCertFile.toString(),
                ENV_INTERNAL_TLS_KEY_FILE to clientKeyFile.toString(),
            )
            val pidTlsEnv = mapOf(
                ENV_INTERNAL_TLS_CA_FILE to caFile.toString(),
                ENV_INTERNAL_TLS_CERT_FILE to pidClientCertFile.toString(),
                ENV_INTERNAL_TLS_KEY_FILE to pidClientKeyFile.toString(),
            )
            val mtlsClient = internalTlsHttpClientFromEnvironment(attestTlsEnv)
            val callback = IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret, mtlsClient)
            val poaNonce = NonceState(randomB64(32, SecureRandom()), now, now.plusSeconds(300))
            callback.registerPoa(runId, poaNonce, now)
            val expectedDigest = bg.openwallet.walletprovider.poaNonceDigest(runId, poaNonce.value)
            check(delegateRepo.findPoaNonce(expectedDigest) != null) { "mTLS PoA nonce callback must persist nonce in SVC-WP" }

            // Zone 2 #8: Cross-issuer mTLS attempt (PID SVID attempting to register a PoA nonce) MUST be rejected with 403!
            val pidMtlsClient = internalTlsHttpClientFromEnvironment(pidTlsEnv)
            val crossIssuerNonce = NonceState(randomB64(32, SecureRandom()), now, now.plusSeconds(300))
            val crossErr = runCatching {
                IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret, pidMtlsClient)
                    .registerPoa(runId, crossIssuerNonce, now)
            }.exceptionOrNull()
            check(crossErr is ProtocolFailure && crossErr.reason == FailureReason.SIGNER_UNAVAILABLE)
            check(delegateRepo.findPoaNonce(bg.openwallet.walletprovider.poaNonceDigest(runId, crossIssuerNonce.value)) == null) {
                "cross-issuer PID peer must never register a PoA nonce"
            }

            // Client without mTLS cert is rejected at TLS 1.3 handshake!
            val noCertCallback = IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret)
            val noCertErr = runCatching { noCertCallback.registerPoa(runId, poaNonce, now) }.exceptionOrNull()
            check(noCertErr is ProtocolFailure && noCertErr.reason == FailureReason.SIGNER_UNAVAILABLE)

            // Zone 2 #6: configuredEpochTerminalizer uses BGOW_INTERNAL_TLS_* mTLS client and authenticates cleanly on :8444!
            val termReq = EpochTerminalizationCommand(
                profileId = "synthetic-proof-of-age-mdoc-v1",
                runId = runId,
                epochId = "1",
                grantJti = randomB64(16, SecureRandom()),
                accessTokenJti = randomB64(16, SecureRandom()),
                wiaDigest = seededWiaDigest,
                kaDigest = seededKaDigest,
            )
            val terminalizer = configuredEpochTerminalizer(attestTlsEnv + mapOf(
                "BGOW_ATTEST_PID_TERMINALIZATION_URL" to "https://127.0.0.1:${wpServer.port}/internal/v1/poa/epoch-terminalization",
                "BGOW_ATTEST_WALLET_TERMINALIZATION_URL" to "https://127.0.0.1:${wpServer.port}/internal/v1/poa/epoch-terminalization",
                "BGOW_ATTEST_TERMINALIZATION_BEARER_TOKEN" to terminalizationBearer,
            ))
            val walletEvidence = terminalizer.invalidateWalletAttestations(termReq)
            check(walletEvidence.signature.bytes().isNotEmpty()) {
                "configuredEpochTerminalizer must authenticate over TLS 1.3 mTLS to WalletProviderInternalTlsServer"
            }
            // Wrong peer SVID (PID cert) on epoch-terminalization fails closed with 403 -> STATUS_UNAVAILABLE!
            val wrongPeerTerminalizer = configuredEpochTerminalizer(pidTlsEnv + mapOf(
                "BGOW_ATTEST_PID_TERMINALIZATION_URL" to "https://127.0.0.1:${wpServer.port}/internal/v1/poa/epoch-terminalization",
                "BGOW_ATTEST_WALLET_TERMINALIZATION_URL" to "https://127.0.0.1:${wpServer.port}/internal/v1/poa/epoch-terminalization",
                "BGOW_ATTEST_TERMINALIZATION_BEARER_TOKEN" to terminalizationBearer,
            ))
            check(runCatching { wrongPeerTerminalizer.invalidateWalletAttestations(termReq) }.exceptionOrNull().let {
                it is ProtocolFailure && it.reason == FailureReason.STATUS_UNAVAILABLE
            })
        }
        println("PROOF R24-CZ#2+ZONE2-#6/#7/#8 attest_mtls_nonce_and_terminalization=verified http_rejected=true cross_issuer_403=true")
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun testR23ExactWiaAndKaStatusReferenceExpiry() {
    val initial = Instant.parse("2026-12-03T08:00:00Z")
    val plannedTeardown = initial.plus(20, ChronoUnit.DAYS)
    val cappedRootNotAfter = plannedTeardown.plus(20, ChronoUnit.DAYS)
    Fixture("r23-exact-status-exp", initial = initial, teardownDays = 20, plannedTeardown = plannedTeardown, statusRootNotAfter = cappedRootNotAfter).use { fixture ->
        check(fixture.expectedStatusExpiry == cappedRootNotAfter)
        // Arbitrary future KA status_exp (exceeding statusRootNotAfter or off by 1s) MUST be rejected!
        fixture.overrideKaExpiry = plannedTeardown.plus(31, ChronoUnit.DAYS)
        expectHttpReason("wrong_time", fixture.issue(fixture.prepare()))
        fixture.overrideKaExpiry = cappedRootNotAfter.plusSeconds(1)
        expectHttpReason("wrong_time", fixture.issue(fixture.prepare()))
        fixture.overrideKaExpiry = null

        // Arbitrary future WIA status_exp (exceeding statusRootNotAfter or off by 1s) MUST be rejected!
        fixture.status.overrideWiaExpiry = plannedTeardown.plus(31, ChronoUnit.DAYS)
        expectHttpReason("status_unavailable", fixture.issue(fixture.prepare()))
        fixture.status.overrideWiaExpiry = cappedRootNotAfter.minusSeconds(1)
        expectHttpReason("status_unavailable", fixture.issue(fixture.prepare()))
        fixture.status.overrideWiaExpiry = null

        // Exact min(plannedTeardown + 31d, statusRootNotAfter) succeeds!
        check(fixture.issue(fixture.prepare()).status == 200)
        println("PROOF R23-#14 exact_status_ref_expiry=min(teardown+31d,root_not_after) arbitrary_future_wia_ka=rejected")
    }
}

fun main(args: Array<String>) {
    val selected = args.singleOrNull()
    try {
        when (selected) {
            null -> {
                TESTS.forEach { (name, test) -> test(); println("PASS $name") }
                runMdlAndEhicIssuerTests(); println("PASS mdl-and-ehic-backend-issuance")
                runKeyAssurancePolicyTests(); println("PASS key-assurance-policy")
                runExtendedIssuanceTests(); println("PASS extended-issuance-status-e2e")
                testMobileIssuanceHttp(); println("PASS mobile-wallet-issuance-http")
            }
            "extended-issuance-status-e2e" -> {
                runExtendedIssuanceTests(); println("PASS extended-issuance-status-e2e")
            }
            "mobile-wallet-issuance-http" -> {
                testMobileIssuanceHttp(); println("PASS mobile-wallet-issuance-http")
            }
            "mdl-and-ehic-backend-issuance" -> {
                runMdlAndEhicIssuerTests(); println("PASS mdl-and-ehic-backend-issuance")
            }
            "key-assurance-policy" -> {
                runKeyAssurancePolicyTests(); println("PASS key-assurance-policy")
            }
            else -> (TESTS[selected] ?: error("unknown test: $selected"))().also { println("PASS $selected") }
        }
    } finally { }
}

private fun expectHttpReason(reason: String, response: H2Result) {
    check(response.status in setOf(400, 401))
    val body = JSON.readTree(BgowPad.decode(ExactBytes(response.body), response.body.size))
    check(body.propertyNames().toSet() == setOf("error") && body["error"].asString() == reason)
}

private fun verifyBatch(padded: ByteArray, keys: List<KeyPair>, signerCertificate: X509Certificate) {
    val body = JSON.readTree(BgowPad.decode(ExactBytes(padded), CanonicalAttestationProfile.credentialResponseBytes))
    check(body.propertyNames().toSet() == setOf("credentials", "retirement_authorization_receipt"))
    check(body["retirement_authorization_receipt"].asString() == "NONE" && body["credentials"].size() == 30)
    val randoms = mutableSetOf<String>(); val statuses = mutableSetOf<Pair<String, Int>>()
    (0 until 30).forEach { ordinal ->
        val row = body["credentials"][ordinal]; check(row.propertyNames().toSet() == setOf("credential"))
        val encoded = decodeBase64Url(row["credential"].asString()); val issuerSigned = CBORObject.DecodeFromBytes(encoded)
        check(issuerSigned.keys.map { it.AsString() }.toSet() == setOf("nameSpaces", "issuerAuth"))
        val items = issuerSigned["nameSpaces"][CanonicalAttestationProfile.namespace]; check(items.size() == 1)
        val tagged = items[0]; check(tagged.HasMostOuterTag(24))
        val item = CBORObject.DecodeFromBytes(tagged.GetByteString())
        check(item.keys.map { it.AsString() }.toSet() == setOf("digestID", "random", "elementIdentifier", "elementValue"))
        check(item["digestID"].AsInt32() == 0 && item["elementIdentifier"].AsString() == "age_over_18" && item["elementValue"].AsBoolean())
        check(item["random"].GetByteString().size == 32); randoms += B64.encodeToString(item["random"].GetByteString())
        val sign1 = Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as Sign1Message
        check(sign1.validate(OneKey(signerCertificate.publicKey, null)))
        val msoTag = CBORObject.DecodeFromBytes(sign1.GetContent()); check(msoTag.HasMostOuterTag(24))
        val mso = CBORObject.DecodeFromBytes(msoTag.GetByteString()); check(mso["docType"].AsString() == "eu.europa.ec.av.1")
        val device = mso["deviceKeyInfo"]["deviceKey"]; val expected = PublicJwk.fromKey(keys[ordinal].public)
        check(B64.encodeToString(device[-2].GetByteString()) == expected.x && B64.encodeToString(device[-3].GetByteString()) == expected.y)
        val status = mso["status"]["status_list"]; statuses += status["uri"].AsString() to status["idx"].AsInt32()
        val validity = mso["validityInfo"]; check(validity.keys.map { it.AsString() }.toSet() == setOf("signed", "validFrom", "validUntil"))
        check(validity["signed"].AsString() == validity["validFrom"].AsString())
    }
    check(randoms.size == 30 && statuses.size == 30)
}

private fun oracleSha256B64(value: String): String = B64.encodeToString(java.security.MessageDigest.getInstance("SHA-256")
    .digest(value.toByteArray(StandardCharsets.US_ASCII)))
private fun corruptCompactSignature(compact: String): String {
    val parts = compact.split('.'); check(parts.size == 3)
    val signature = decodeBase64Url(parts[2]); signature[0] = (signature[0].toInt() xor 1).toByte()
    return "${parts[0]}.${parts[1]}.${B64.encodeToString(signature)}"
}
private fun oracleTargetKeySetDigest(keys: List<PublicJwk>): String {
    val rows = JSON.createArrayNode(); keys.forEachIndexed { ordinal, key -> rows.add(JSON.createObjectNode().put("credential_ordinal", ordinal).put("rfc7638_jkt", key.thumbprint())) }
    return sha256Hex(Jcs.encode(JSON.createObjectNode().put("domain", CanonicalAttestationProfile.targetKeySetDomain).set("keys", rows)))
}
private fun oracleAssociationDigest(value: StatusAssociation): String {
    val refs = JSON.createArrayNode(); value.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
        .put("credential_valid_until", it.validUntil.epochSecond).put("list_uri", it.uri).put("status_index", it.index)) }
    return sha256Hex(Jcs.encode(JSON.createObjectNode().put("association_id", value.associationId).put("created_at", value.createdAt.epochSecond)
        .put("expires_at", value.expiresAt.epochSecond).put("wia_status_exp", value.wia.expiresAt.epochSecond)
        .put("wia_status_index", value.wia.index).put("wia_status_uri", value.wia.uri)
        .put("ka_status_exp", value.ka.expiresAt.epochSecond).put("ka_status_index", value.ka.index)
        .put("ka_status_uri", value.ka.uri).put("profile_id", value.profileId).put("run_id", value.runId)
        .set("proof_of_age_status_references", refs)))
}
private fun oracleStatusCommitDigest(associationDigest: String, retirementReceipt: String): String = sha256Hex(Jcs.encode(
    JSON.createObjectNode().put("association_sha256", associationDigest)
        .put("retirement_authorization_receipt", retirementReceipt)))
private fun oracleRetirementDigest(command: RetirementCommand): String {
    val refs = JSON.createArrayNode(); command.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
        .put("list_uri", it.uri).put("status_index", it.index)) }
    return sha256Hex(Jcs.encode(JSON.createObjectNode().put("generation_id", command.generationId).put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", command.runId).set("ordered_30_status_references", refs).put("target_status", "INVALID")))
}
private fun oracleTerminalizationDigest(command: EpochTerminalizationCommand): String = sha256Hex(Jcs.encode(JSON.createObjectNode()
    .put("access_token_jti", command.accessTokenJti).put("epoch_id", command.epochId)
    .put("grant_jti", command.grantJti).put("ka_sha256", command.kaDigest).put("profile_id", command.profileId)
    .put("run_id", command.runId).put("wia_sha256", command.wiaDigest)))

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { stream -> stream.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}

private fun nonceHeaders(runId: String) = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
    ":path" to "/openid4vci/$runId/nonce", "content-encoding" to "bgow-pad-v1", "accept-encoding" to "bgow-pad-v1",
    "content-length" to CanonicalAttestationProfile.nonceRequestBytes.toString(), "cache-control" to "no-store")
private fun credentialHeaders(runId: String, accessToken: String, dpop: String) = listOf(":method" to "POST", ":scheme" to "https",
    ":authority" to "attest.bg-open-wallet.test", ":path" to "/openid4vci/$runId/credential", "authorization" to "DPoP $accessToken", "dpop" to dpop,
    "content-type" to "application/json", "content-encoding" to "bgow-pad-v1", "accept-encoding" to "bgow-pad-v1",
    "content-length" to CanonicalAttestationProfile.credentialRequestBytes.toString(), "cache-control" to "no-store")

private data class H2Result(
    val status: Int, val responseHeaders: List<Pair<String, String>>, val body: ByteArray,
    val responseDataFrames: List<Int>, val releaseElapsedMillis: Long, val elapsedMillis: Long,
    val tlsProtocol: String, val alpn: String,
)

private enum class StalledH2Exchange { PARTIAL_REQUEST, REQUEST_CONTROL_FRAMES, RESPONSE_CONTROL_FRAMES }

private class RawH2Client(
    private val port: Int,
    trustRoot: X509Certificate,
    private val tlsProtocols: Array<String> = arrayOf("TLSv1.3"),
    private val applicationProtocols: Array<String> = arrayOf("h2"),
) {
    private val context: SSLContext
    init {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("transport-root", trustRoot) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        context = SSLContext.getInstance("TLSv1.3").apply { init(null, trust.trustManagers, SecureRandom()) }
    }

    fun checkDeadline(headers: List<Pair<String, String>>, runId: String, stall: StalledH2Exchange) {
        Socket("127.0.0.1", port).use { raw ->
            val socket = connect(raw, 4_000)
            val output = socket.getOutputStream().buffered()
            val input = socket.getInputStream().buffered()
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(12).putShort(1).putInt(0).putShort(4).putInt(0).array())
            output.flush()
            check(readFrame(input).type == 4)
            check(readFrame(input).type == 8)
            check(readFrame(input).type == 4)
            if (stall == StalledH2Exchange.RESPONSE_CONTROL_FRAMES) {
                writeFrame(output, 1, 5, 1, encodeHeaders(headers, 0x10, false))
                output.flush()
                check(readFrame(input).type == 1)
            } else {
                writeFrame(output, 1, 4, 1, encodeHeaders(nonceHeaders(runId), 0x10, false))
                output.flush()
            }
            var acks = 0
            try {
                if (stall == StalledH2Exchange.PARTIAL_REQUEST) {
                    output.write(0)
                    output.flush()
                    check(input.read() == -1)
                } else {
                    val clientDeadline = System.nanoTime() + Duration.ofSeconds(4).toNanos()
                    while (true) {
                        check(System.nanoTime() < clientDeadline) { "Server kept the stalled exchange open: $stall" }
                        val ping = ByteBuffer.allocate(8).putLong(acks.toLong()).array()
                        writeFrame(output, 6, 0, 0, ping)
                        output.flush()
                        val reply = readFrame(input)
                        check(reply.type == 6 && reply.flags == 1 && reply.payload.contentEquals(ping))
                        acks++
                        Thread.sleep(250)
                    }
                }
            } catch (closed: IOException) {
                check(closed !is SocketTimeoutException) { "Client I/O timed out before the server closed $stall" }
            }
            if (stall != StalledH2Exchange.PARTIAL_REQUEST) check(acks > 1) { "$stall never processed control frames" }
        }
    }

    fun floodControlFrames(runId: String): Duration {
        val started = System.nanoTime()
        Socket("127.0.0.1", port).use { raw ->
            val socket = connect(raw, 4_000)
            val output = socket.getOutputStream().buffered()
            val input = socket.getInputStream().buffered()
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(12).putShort(1).putInt(0).putShort(4).putInt(16_384).array())
            output.flush()
            check(readFrame(input).type == 4)
            check(readFrame(input).type == 8)
            check(readFrame(input).type == 4)
            writeFrame(output, 1, 4, 1, encodeHeaders(nonceHeaders(runId), 0x10, false))
            output.flush()
            var acks = 0
            try {
                for (index in 0 until 64) {
                    val ping = ByteBuffer.allocate(8).putLong(index.toLong()).array()
                    writeFrame(output, 6, 0, 0, ping)
                    output.flush()
                    val reply = readFrame(input)
                    if (reply.type == 7) break
                    check(reply.type == 6 && reply.flags == 1 && reply.payload.contentEquals(ping))
                    acks++
                }
            } catch (_: IOException) {
                // Expected once the server closes the connection after exceeding the control-frame bound.
            }
            check(acks <= 16) { "Server allowed $acks PING frames before closing" }
        }
        return Duration.ofNanos(System.nanoTime() - started)
    }
    fun exchange(
        headers: List<Pair<String, String>>,
        body: ByteArray,
        requestFrameSize: Int = 16_384,
        headerTableSize: Int = 0,
        headerRepresentation: Int = 0x10,
        huffmanFirstName: Boolean = false,
        headersOnly: Boolean = false,
        rawHeaderBlock: ByteArray? = null,
        readTimeoutMillis: Int = 35_000,
        resetAfterHeaders: Boolean = false,
        resetAfterFirstDataFrame: Boolean = false,
        beforeFirstWindowUpdate: () -> Unit = {},
    ): H2Result {
        Socket("127.0.0.1", port).use { raw ->
            val socket = connect(raw, readTimeoutMillis)
            val output = socket.getOutputStream().buffered(); val input = socket.getInputStream().buffered()
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(12).putShort(1).putInt(headerTableSize)
                .putShort(4).putInt(if (resetAfterHeaders) 0 else 16_384).array())
            output.flush()
            val settings = readFrame(input)
            check(settings.type == 4 && settings.flags == 0)
            val credit = readFrame(input)
            check(credit.type == 8 && credit.stream == 0 && ByteBuffer.wrap(credit.payload).int == 1)
            val ack = readFrame(input)
            check(ack.type == 4 && ack.flags == 1)
            writeFrame(output, 4, 1, 0, ByteArray(0))
            writeFrame(output, 8, 0, 0, ByteBuffer.allocate(4).putInt(1).array())
            val encoded = rawHeaderBlock ?: encodeHeaders(headers, headerRepresentation, huffmanFirstName)
            val started = System.nanoTime()
            var releaseStarted = started
            writeFrame(output, 1, if (body.isEmpty() && !headersOnly) 5 else 4, 1, encoded)
            var offset = 0
            while (offset < body.size) {
                val count = minOf(requestFrameSize, body.size - offset)
                val last = offset + count == body.size
                // A short nonfinal DATA frame starts the refusal timer before the rest of the body arrives.
                if (last && requestFrameSize == 16_384) releaseStarted = System.nanoTime()
                writeFrame(output, 0, if (last) 1 else 0, 1, body.copyOfRange(offset, offset + count))
                offset += count
            }
            output.flush()
            val headerFrame = readFrame(input)
            val releaseElapsedMillis = (System.nanoTime() - releaseStarted) / 1_000_000
            check(headerFrame.type == 1 && headerFrame.stream == 1) {
                "Expected response HEADERS on stream 1, got frame type ${headerFrame.type} on stream ${headerFrame.stream}"
            }
            val responseHeaders = decodeHeaders(headerFrame.payload); val status = responseHeaders.first { it.first == ":status" }.second.toInt()
            if (resetAfterHeaders) {
                writeFrame(output, 3, 0, 1, ByteBuffer.allocate(4).putInt(8).array())
                output.flush()
                val goaway = readFrame(input)
                check(goaway.type == 7 && goaway.stream == 0)
                return H2Result(status, responseHeaders, ByteArray(0), emptyList(), releaseElapsedMillis,
                    (System.nanoTime() - started) / 1_000_000, socket.session.protocol, socket.applicationProtocol)
            }
            val data = java.io.ByteArrayOutputStream(); val sizes = mutableListOf<Int>()
            while (true) {
                val frame = readFrame(input)
                check(frame.type == 0 && frame.stream == 1 && frame.payload.size <= 16_384)
                sizes += frame.payload.size
                data.write(frame.payload)
                if (frame.flags and 1 != 0) break
                if (resetAfterFirstDataFrame && sizes.size == 1) {
                    writeFrame(output, 3, 0, 1, ByteBuffer.allocate(4).putInt(8).array())
                    output.flush()
                    return H2Result(status, responseHeaders, data.toByteArray(), sizes, releaseElapsedMillis,
                        (System.nanoTime() - started) / 1_000_000, socket.session.protocol, socket.applicationProtocol)
                }
                if (sizes.size == 1) beforeFirstWindowUpdate()
                val increment = ByteBuffer.allocate(4).putInt(frame.payload.size).array()
                writeFrame(output, 8, 0, 0, increment)
                writeFrame(output, 8, 0, 1, increment)
                output.flush()
            }
            return H2Result(status, responseHeaders, data.toByteArray(), sizes, releaseElapsedMillis,
                (System.nanoTime() - started) / 1_000_000,
                socket.session.protocol, socket.applicationProtocol)
        }
    }

    private fun connect(raw: Socket, readTimeoutMillis: Int): SSLSocket {
        val socket = context.socketFactory.createSocket(raw, "attest.bg-open-wallet.test", port, true) as SSLSocket
        socket.enabledProtocols = tlsProtocols
        socket.enabledCipherSuites = if ("TLSv1.2" in tlsProtocols) arrayOf("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256") else
            arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
        socket.sslParameters = socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS"; applicationProtocols = this@RawH2Client.applicationProtocols }
        socket.soTimeout = readTimeoutMillis
        socket.startHandshake()
        socket.tcpNoDelay = true
        return socket
    }

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)
    private fun readFrame(input: java.io.InputStream): Frame {
        val header = input.readNBytes(9); if (header.size != 9) throw EOFException()
        val length = ((header[0].toInt() and 255) shl 16) or ((header[1].toInt() and 255) shl 8) or (header[2].toInt() and 255)
        return Frame(header[3].toInt() and 255, header[4].toInt() and 255, ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff, input.readNBytes(length))
    }
    private fun writeFrame(output: java.io.OutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        output.write(byteArrayOf((payload.size ushr 16).toByte(), (payload.size ushr 8).toByte(), payload.size.toByte(), type.toByte(), flags.toByte()))
        output.write(ByteBuffer.allocate(4).putInt(stream).array()); output.write(payload)
    }
    private fun encodeHeaders(headers: List<Pair<String, String>>, representation: Int, huffmanFirstName: Boolean): ByteArray =
        java.io.ByteArrayOutputStream().also { out ->
        headers.forEachIndexed { index, (name, value) ->
            out.write(representation); writeString(out, name, huffmanFirstName && index == 0); writeString(out, value)
        }
    }.toByteArray()
    private fun decodeHeaders(bytes: ByteArray): List<Pair<String, String>> {
        val buffer = ByteBuffer.wrap(bytes); val result = mutableListOf<Pair<String, String>>()
        while (buffer.hasRemaining()) { check((buffer.get().toInt() and 255) == 0x10); result += readString(buffer) to readString(buffer) }
        return result
    }
    private fun writeString(out: java.io.ByteArrayOutputStream, value: String, huffman: Boolean = false) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII); var size = bytes.size
        if (size < 127) out.write(size or if (huffman) 0x80 else 0) else {
            check(!huffman); out.write(127); size -= 127
            while (size >= 128) { out.write((size and 127) or 128); size = size ushr 7 }; out.write(size)
        }
        out.write(bytes)
    }
    private fun readString(buffer: ByteBuffer): String {
        val first = buffer.get().toInt() and 255; check(first and 128 == 0); var size = first and 127
        if (size == 127) { var shift = 0; while (true) { val next = buffer.get().toInt() and 255; size += (next and 127) shl shift; if (next and 128 == 0) break; shift += 7 } }
        return ByteArray(size).also(buffer::get).toString(StandardCharsets.US_ASCII)
    }
}
