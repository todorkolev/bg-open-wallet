package bg.openwallet.pidprovider

import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.boot.WebApplicationType
import org.springframework.boot.autoconfigure.EnableAutoConfiguration
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.annotation.Configuration
import org.springframework.context.support.GenericApplicationContext
import org.springframework.web.reactive.config.EnableWebFlux
import java.math.BigInteger
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date

internal fun runPidBatchIssuanceTests() {
    testBatchMdocPidIssuanceUnlinkable()
    testBatchSdJwtPidIssuanceUnlinkable()
    testBatchPidNegativeRejectionsAndRevocation()
    testBatchPidHttpEndpointLoopback()
}

private data class BatchTestEnvironment(
    val now: Instant,
    val clock: Clock,
    val runId: String,
    val mdocIaca: X509Certificate,
    val mdocDs: X509Certificate,
    val sdRoot: X509Certificate,
    val sdLeaf: X509Certificate,
    val record: CanonicalPidRecord,
    val engine: PidBatchIssuanceEngine,
)

private fun newBatchEnvironment(): BatchTestEnvironment {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val now = Instant.parse("2026-09-01T12:00:00Z")
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    val runId = B64.encodeToString(ByteArray(16) { (it + 7).toByte() })

    val activation = now.minusSeconds(120)
    val teardown = now.plusSeconds(25L * 24 * 3600)
    val ext = JcaX509ExtensionUtils()

    // mDoc IACA + Document Signer + CRL
    val iacaKey = generateP256KeyPair()
    val dsKey = generateP256KeyPair()
    val iacaName = X500Name("CN=BGOW Batch Test PID IACA")
    val dsName = X500Name("CN=BGOW Batch Test PID DS")
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(31L * 24 * 3600)), iacaName, iacaKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(iacaKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val ds = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(20L * 24 * 3600)), dsName, dsKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(dsKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
            setNextUpdate(Date.from(now.plusSeconds(23 * 3600L)))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream(),
    ) as X509CRL

    val mdocMaterial = DocumentSignerMaterial(
        deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, dsKey.public),
        activation, teardown, dsKey, ds.encoded, iaca.encoded, crl.encoded,
    )
    val mdocIssuer = MdocIssuer(mdocMaterial, clock)

    // SD-JWT Root CA + Leaf Signer
    val sdRootKey = generateP256KeyPair()
    val sdLeafKey = generateP256KeyPair()
    val sdRootName = X500Name("CN=BGOW Batch Test SD-JWT Root")
    val sdLeafName = X500Name("CN=BGOW Batch Test SD-JWT Signer")
    val sdRoot = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            sdRootName, BigInteger.valueOf(10), Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(31L * 24 * 3600)), sdRootName, sdRootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(sdRootKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(sdRootKey.private)),
    )
    val sdLeaf = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            sdRootName, BigInteger.valueOf(11), Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(20L * 24 * 3600)), sdLeafName, sdLeafKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(sdLeafKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(sdRoot))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(sdRootKey.private)),
    )
    val sdMaterial = SdJwtSignerMaterial(
        CanonicalPidProfile.sdJwtSignerLogicalKeyId,
        deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, sdLeafKey.public),
        sdLeafKey,
        listOf(sdLeaf.encoded),
    )
    val sdJwtIssuer = SdJwtIssuer(sdMaterial)

    val record = syntheticCanonicalRecord(
        "batch-tx-001", now.minusSeconds(60), now.minusSeconds(60),
        now.plusSeconds(20L * 24 * 3600), "1990-02-03",
    )
    val engine = PidBatchIssuanceEngine(mdocIssuer, sdJwtIssuer, runId, clock)
    return BatchTestEnvironment(now, clock, runId, iaca, ds, sdRoot, sdLeaf, record, engine)
}

private fun generateP256KeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

private fun testBatchMdocPidIssuanceUnlinkable() {
    val env = newBatchEnvironment()
    val wiaThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint()
    val dpopThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint()
    val holderKeyPairs = List(10) { generateP256KeyPair() }
    val holderPublicKeys = holderKeyPairs.map { it.public as ECPublicKey }

    val response = env.engine.issueBatch(
        env.record,
        PidBatchRequest(
            transactionId = "tx-mdoc-batch-10",
            format = PidConfiguration.MDOC,
            holderPublicKeys = holderPublicKeys,
            wiaThumbprint = wiaThumbprint,
            dpopThumbprint = dpopThumbprint,
            nonce = "nonce-mdoc-batch-001",
        ),
    )

    check(response.issuedCount == 10) { "expected 10 issued credentials, got ${response.issuedCount}" }
    check(response.singleUse) { "batch response must enforce singleUse=true" }
    check(response.credentials.size == 10)
    check(response.credentials.all { it.maxUses == 1 && it.format == PidConfiguration.MDOC })
    check(response.credentials.map { it.instanceId }.distinct().size == 10)

    val observedThumbprints = mutableSetOf<String>()
    val observedStatusIndices = mutableSetOf<Int>()
    val observedStatusRefs = mutableSetOf<StatusReference>()
    val observedSignatures = mutableSetOf<String>()
    val observedItemRandoms = mutableSetOf<String>()
    var totalItemsChecked = 0

    response.credentials.forEachIndexed { ordinal, instance ->
        val issuerSigned = CBORObject.DecodeFromBytes(instance.encodedCredential.bytes())
        check(issuerSigned.keys.map { it.AsString() }.toSet() == setOf("nameSpaces", "issuerAuth"))

        val sign1 = Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as Sign1Message
        check(sign1.validate(OneKey(env.mdocDs.publicKey, null))) { "COSE_Sign1 signature failed for ordinal $ordinal" }
        // Extract COSE_Sign1 raw signature bytes (4th element of the CBOR array) to verify unlinkability
        val coseArray = issuerSigned["issuerAuth"]
        val sigB64 = B64.encodeToString(coseArray[3].GetByteString())
        observedSignatures.add(sigB64)

        val msoTag = CBORObject.DecodeFromBytes(sign1.GetContent())
        check(msoTag.HasMostOuterTag(24))
        val mso = CBORObject.DecodeFromBytes(msoTag.GetByteString())
        check(mso["docType"].AsString() == CanonicalPidProfile.mdoc.typeIdentifier)

        // Verify deviceKey matches holderPublicKeys[ordinal]
        val expectedJwk = PublicJwk.fromKey(holderPublicKeys[ordinal])
        val deviceKey = mso["deviceKeyInfo"]["deviceKey"]
        val decodedJwk = PublicJwk(
            crv = "P-256",
            kty = "EC",
            x = B64.encodeToString(deviceKey[-2].GetByteString()),
            y = B64.encodeToString(deviceKey[-3].GetByteString()),
        )
        check(decodedJwk == expectedJwk) { "deviceKey mismatch at ordinal $ordinal" }
        check(decodedJwk.thumbprint() == instance.keyThumbprint)
        observedThumbprints.add(decodedJwk.thumbprint())

        // Verify status reference matches MSO
        val statusList = mso["status"]["status_list"]
        val statusRef = StatusReference(statusList["idx"].AsInt32(), statusList["uri"].AsString())
        check(statusRef == instance.statusRef)
        observedStatusIndices.add(statusRef.idx)
        observedStatusRefs.add(statusRef)

        // Verify every IssuerSignedItem digest against MSO valueDigests and collect item random salts
        val namespace = CanonicalPidProfile.mdocNamespace
        val items = issuerSigned["nameSpaces"][namespace]
        val digests = mso["valueDigests"][namespace]
        check(items.size() == CanonicalPidProfile.claimMapping.size)
        for (i in 0 until items.size()) {
            val taggedItem = items[i]
            check(taggedItem.HasMostOuterTag(24))
            val encodedTaggedBytes = taggedItem.EncodeToBytes()
            val item = CBORObject.DecodeFromBytes(taggedItem.GetByteString())
            val digestId = item["digestID"].AsInt32()
            val expectedDigest = MessageDigest.getInstance("SHA-256").digest(encodedTaggedBytes)
            val actualDigest = digests[CBORObject.FromObject(digestId)].GetByteString()
            check(expectedDigest.contentEquals(actualDigest)) { "MSO digest mismatch at ordinal $ordinal digestId $digestId" }
            val randomSalt = item["random"].GetByteString()
            check(randomSalt.size == CanonicalPidProfile.issuerSignedItemRandomBytes)
            observedItemRandoms.add(B64.encodeToString(randomSalt))
            totalItemsChecked += 1
        }
    }

    check(observedThumbprints.size == 10) { "all 10 deviceKey thumbprints must be distinct" }
    check(observedStatusIndices.size == 10) { "all 10 status indices must be distinct" }
    check(observedStatusRefs.size == 10) { "all 10 status references must be distinct" }
    check(observedSignatures.size == 10) { "all 10 COSE_Sign1 signatures must be distinct" }
    check(observedItemRandoms.size == totalItemsChecked) { "all IssuerSignedItem random salts across all 10 mDocs must be distinct" }
}

private fun testBatchSdJwtPidIssuanceUnlinkable() {
    val env = newBatchEnvironment()
    val wiaThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint()
    val dpopThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint()
    val holderKeyPairs = List(10) { generateP256KeyPair() }
    val holderPublicKeys = holderKeyPairs.map { it.public as ECPublicKey }

    val response = env.engine.issueBatch(
        env.record,
        PidBatchRequest(
            transactionId = "tx-sdjwt-batch-10",
            format = PidConfiguration.SD_JWT,
            holderPublicKeys = holderPublicKeys,
            wiaThumbprint = wiaThumbprint,
            dpopThumbprint = dpopThumbprint,
            nonce = "nonce-sdjwt-batch-001",
        ),
    )

    check(response.issuedCount == 10)
    check(response.singleUse)
    check(response.credentials.size == 10)
    check(response.credentials.all { it.maxUses == 1 && it.format == PidConfiguration.SD_JWT })

    val observedThumbprints = mutableSetOf<String>()
    val observedStatusIndices = mutableSetOf<Int>()
    val observedSignatures = mutableSetOf<String>()
    val observedSalts = mutableSetOf<String>()
    var totalDisclosuresChecked = 0
    val certFactory = CertificateFactory.getInstance("X.509")

    response.credentials.forEachIndexed { ordinal, instance ->
        val raw = instance.encodedCredential.bytes().toString(Charsets.US_ASCII)
        val parts = raw.split('~')
        check(parts.size >= 3 && parts.last().isEmpty()) { "invalid SD-JWT format at ordinal $ordinal" }
        val compactJws = parts[0]
        val disclosures = parts.subList(1, parts.size - 1)
        check(disclosures.size == CanonicalPidProfile.claimMapping.size)

        val jws = Jose.decode(compactJws)
        check(jws.header["typ"].asString() == CanonicalPidProfile.sdJwt.format)
        val x5c = jws.header["x5c"]
        check(x5c.isArray && x5c.size() == 1)
        val leafDer = Base64.getDecoder().decode(x5c[0].asString())
        val leafCert = certFactory.generateCertificate(leafDer.inputStream()) as X509Certificate
        leafCert.verify(env.sdRoot.publicKey)
        Jose.verify(jws, leafCert.publicKey)

        observedSignatures.add(B64.encodeToString(jws.signature()))

        // Verify cnf.jwk matches holderPublicKeys[ordinal]
        val expectedJwk = PublicJwk.fromKey(holderPublicKeys[ordinal])
        val cnfJwk = PublicJwk.from(jws.payload["cnf"]["jwk"])
        check(cnfJwk == expectedJwk) { "cnf.jwk mismatch at ordinal $ordinal" }
        check(cnfJwk.thumbprint() == instance.keyThumbprint)
        observedThumbprints.add(cnfJwk.thumbprint())

        // Verify status reference
        val statusNode = jws.payload["status"]["status_list"]
        val statusRef = StatusReference(statusNode["idx"].asInt(), statusNode["uri"].asString())
        check(statusRef == instance.statusRef)
        observedStatusIndices.add(statusRef.idx)

        // Verify every disclosure digest is in _sd and collect unique salts
        val sdDigests = (0 until jws.payload["_sd"].size()).map { jws.payload["_sd"][it].asString() }.toSet()
        check(sdDigests.size == disclosures.size)
        for (disclosure in disclosures) {
            val digest = sha256B64(disclosure)
            check(digest in sdDigests) { "disclosure digest missing from _sd at ordinal $ordinal" }
            val decoded = JSON.readTree(decodeBase64UrlNoPadding(disclosure))
            check(decoded.isArray && decoded.size() == 3)
            observedSalts.add(decoded[0].asString())
            totalDisclosuresChecked += 1
        }
    }

    check(observedThumbprints.size == 10) { "all 10 cnf.jwk thumbprints must be distinct" }
    check(observedStatusIndices.size == 10) { "all 10 status indices must be distinct" }
    check(observedSignatures.size == 10) { "all 10 SD-JWT signatures must be distinct" }
    check(observedSalts.size == totalDisclosuresChecked) { "all disclosure salts across all 10 SD-JWTs must be distinct" }
}

private fun testBatchPidNegativeRejectionsAndRevocation() {
    val env = newBatchEnvironment()
    val wiaKey = generateP256KeyPair()
    val dpopKey = generateP256KeyPair()
    val wiaThumbprint = PublicJwk.fromKey(wiaKey.public).thumbprint()
    val dpopThumbprint = PublicJwk.fromKey(dpopKey.public).thumbprint()

    fun expectFailure(expected: FailureReason, block: () -> Unit) {
        val failure = try {
            block()
            error("expected ProtocolFailure($expected)")
        } catch (ex: ProtocolFailure) {
            ex
        }
        check(failure.reason == expected) { "expected=$expected actual=${failure.reason}" }
    }

    // 1. Duplicate holder key inside a single batch -> KEY_REUSE
    val dupKey = generateP256KeyPair().public as ECPublicKey
    expectFailure(FailureReason.KEY_REUSE) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-dup-in-batch",
                format = PidConfiguration.MDOC,
                holderPublicKeys = listOf(dupKey, generateP256KeyPair().public as ECPublicKey, dupKey),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-dup-in-batch",
            ),
        )
    }

    // 2. Reuse of WIA key -> KEY_REUSE
    expectFailure(FailureReason.KEY_REUSE) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-reuse-wia",
                format = PidConfiguration.MDOC,
                holderPublicKeys = listOf(wiaKey.public as ECPublicKey),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-reuse-wia",
            ),
        )
    }

    // 3. Reuse of DPoP key -> KEY_REUSE
    expectFailure(FailureReason.KEY_REUSE) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-reuse-dpop",
                format = PidConfiguration.SD_JWT,
                holderPublicKeys = listOf(dpopKey.public as ECPublicKey),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-reuse-dpop",
            ),
        )
    }

    // 4. Batch size 0 -> WRONG_BODY
    expectFailure(FailureReason.WRONG_BODY) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-size-0",
                format = PidConfiguration.MDOC,
                holderPublicKeys = emptyList(),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-size-0",
            ),
        )
    }

    // 5. Batch size 31 -> WRONG_BODY
    expectFailure(FailureReason.WRONG_BODY) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-size-31",
                format = PidConfiguration.MDOC,
                holderPublicKeys = List(31) { generateP256KeyPair().public as ECPublicKey },
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-size-31",
            ),
        )
    }

    // 6. Issue valid batch of 10, then test cross-batch key reuse + nonce replay + revocation
    val batch1Keys = List(10) { generateP256KeyPair().public as ECPublicKey }
    val batch1 = env.engine.issueBatch(
        env.record,
        PidBatchRequest(
            transactionId = "tx-valid-batch-1",
            format = PidConfiguration.MDOC,
            holderPublicKeys = batch1Keys,
            wiaThumbprint = wiaThumbprint,
            dpopThumbprint = dpopThumbprint,
            nonce = "nonce-valid-batch-1",
        ),
    )

    // Cross-batch key reuse -> KEY_REUSE
    expectFailure(FailureReason.KEY_REUSE) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-cross-batch-reuse",
                format = PidConfiguration.SD_JWT,
                holderPublicKeys = listOf(generateP256KeyPair().public as ECPublicKey, batch1Keys[3]),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-cross-batch-reuse",
            ),
        )
    }

    // Replayed nonce -> REPLAY
    expectFailure(FailureReason.REPLAY) {
        env.engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-replay-nonce",
                format = PidConfiguration.MDOC,
                holderPublicKeys = listOf(generateP256KeyPair().public as ECPublicKey),
                wiaThumbprint = wiaThumbprint,
                dpopThumbprint = dpopThumbprint,
                nonce = "nonce-valid-batch-1",
            ),
        )
    }

    // Individual instance revocation
    val singleInstance = batch1.credentials.first()
    check(!env.engine.isInstanceRevoked(singleInstance.instanceId))
    check(!env.engine.isBatchRevoked(batch1.batchId))
    val revokedSingleRef = env.engine.revokeInstance(singleInstance.instanceId)
    check(revokedSingleRef == singleInstance.statusRef)
    check(env.engine.isInstanceRevoked(singleInstance.instanceId))
    check(!env.engine.isBatchRevoked(batch1.batchId))

    // Full batch revocation returns all 10 status indices cleanly
    val revocation = env.engine.revokeBatch(batch1.batchId)
    check(!revocation.alreadyRevoked)
    check(revocation.batchId == batch1.batchId)
    check(revocation.revokedStatusReferences.size == 10)
    check(revocation.revokedStatusReferences == batch1.credentials.map { it.statusRef })
    check(env.engine.isBatchRevoked(batch1.batchId))
    check(batch1.credentials.all { env.engine.isInstanceRevoked(it.instanceId) })
    check(env.engine.revokedStatusReferences() == batch1.credentials.map { it.statusRef }.toSet())

    // Idempotent repeat batch revocation
    val repeatRevocation = env.engine.revokeBatch(batch1.batchId)
    check(repeatRevocation.alreadyRevoked)
    check(repeatRevocation.revokedStatusReferences == revocation.revokedStatusReferences)
}

@Configuration(proxyBeanMethods = false)
@EnableAutoConfiguration
@EnableWebFlux
private class BatchHttpTestConfiguration

private fun testBatchPidHttpEndpointLoopback() {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val now = Instant.parse("2026-09-01T12:00:00Z")
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    val runId = B64.encodeToString(ByteArray(16) { (it + 19).toByte() })
    val activation = now.minusSeconds(120)
    val teardown = now.plusSeconds(25L * 24 * 3600)
    val attestationExpiry = teardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS)
    val ext = JcaX509ExtensionUtils()

    // mDoc IACA + DS + CRL
    val iacaKey = generateP256KeyPair()
    val dsKey = generateP256KeyPair()
    val iacaName = X500Name("CN=BGOW Batch HTTP Test IACA")
    val dsName = X500Name("CN=BGOW Batch HTTP Test DS")
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(60L * 24 * 3600)), iacaName, iacaKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(iacaKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val ds = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(50L * 24 * 3600)), dsName, dsKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(dsKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
            setNextUpdate(Date.from(now.plusSeconds(23 * 3600L)))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream(),
    ) as X509CRL
    val mdocIssuer = MdocIssuer(
        DocumentSignerMaterial(
            deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, dsKey.public),
            activation, teardown, dsKey, ds.encoded, iaca.encoded, crl.encoded,
        ),
        clock,
    )

    // SD-JWT Root + Leaf
    val sdRootKey = generateP256KeyPair()
    val sdLeafKey = generateP256KeyPair()
    val sdRootName = X500Name("CN=BGOW Batch HTTP Test SD Root")
    val sdLeafName = X500Name("CN=BGOW Batch HTTP Test SD Leaf")
    val sdRoot = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            sdRootName, BigInteger.valueOf(10), Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(60L * 24 * 3600)), sdRootName, sdRootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(sdRootKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(sdRootKey.private)),
    )
    val sdLeaf = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            sdRootName, BigInteger.valueOf(11), Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(50L * 24 * 3600)), sdLeafName, sdLeafKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(sdLeafKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(sdRoot))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(sdRootKey.private)),
    )
    val sdJwtIssuer = SdJwtIssuer(
        SdJwtSignerMaterial(
            CanonicalPidProfile.sdJwtSignerLogicalKeyId,
            deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, sdLeafKey.public),
            sdLeafKey,
            listOf(sdLeaf.encoded),
        ),
    )

    // Wallet attestation root + WIA/KA leaf signers
    val walletRootKey = generateP256KeyPair()
    val wiaSignerKey = generateP256KeyPair()
    val kaSignerKey = generateP256KeyPair()
    val walletRootName = X500Name("CN=BGOW Batch HTTP Wallet Root")
    val walletRoot = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            walletRootName, BigInteger.valueOf(20), Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(60L * 24 * 3600)), walletRootName, walletRootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(walletRootKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(walletRootKey.private)),
    )
    val wiaSignerCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            walletRootName, BigInteger.valueOf(21), Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(50L * 24 * 3600)), X500Name("CN=BGOW Batch HTTP WIA Signer"), wiaSignerKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(wiaSignerKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(walletRoot))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(walletRootKey.private)),
    )
    val attestationTrust = AttestationSignerTrust(walletRoot, setOf(wiaSignerKey.public), setOf(kaSignerKey.public))
    val statusResolver = AttestationStatusResolver { _, _, _, _ -> attestationExpiry }
    val wiaStatusUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, runId, "list-1")
    val kaStatusUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, runId, "list-1")
    val profile = AttestationProfile(
        "1.0.0-batch-test",
        CanonicalPidProfile.walletCertificationUri,
        CanonicalPidProfile.keyCertificationUri,
        wiaStatusUri,
        kaStatusUri,
        attestationExpiry,
    )
    val service = PidIssuanceService(
        activeRunId = runId,
        walletAuthority = walletRootKey.public,
        pidSource = CanonicalPidSource { issuanceId ->
            CanonicalPidDecision(
                syntheticCanonicalRecord(issuanceId, now.minusSeconds(30), now.minusSeconds(30), now.plusSeconds(20L * 86400)),
                null,
            )
        },
        mdocIssuer = mdocIssuer,
        sdJwtIssuer = sdJwtIssuer,
        receiptKey = generateP256KeyPair(),
        clock = clock,
        store = PidStateStore(MemoryPidPersistence()),
        attestationProfile = profile,
        poaGrantKey = generateP256KeyPair(),
        poaTokenKey = generateP256KeyPair(),
        walletCleanup = WalletCleanup { error("unexpected cleanup") },
        consentAuthority = PoaConsentAuthority { decision, _ -> sha256Hex(decision.toByteArray(StandardCharsets.UTF_8)) },
        unitInvalidationAuthority = UnitInvalidationAuthority { _, _ -> error("unexpected invalidation") },
        attestationSignerTrust = attestationTrust,
        attestationStatusResolver = statusResolver,
        plannedTeardown = teardown,
    )

    val context = SpringApplicationBuilder(BatchHttpTestConfiguration::class.java)
        .web(WebApplicationType.REACTIVE)
        .properties(
            mapOf(
                "server.port" to "0",
                "spring.main.banner-mode" to "off",
                "logging.level.root" to "ERROR",
                "server.forward-headers-strategy" to "framework",
                "spring.autoconfigure.exclude" to "org.springframework.boot.r2dbc.autoconfigure.R2dbcAutoConfiguration",
            ),
        )
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { app ->
            app.beanFactory.registerSingleton("batchTestPidController", PidController(service, emptyMap()))
            app.beanFactory.registerSingleton("batchTestPidFailureAdvice", PidFailureAdvice())
        }).run()

    val client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(3))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    try {
        val port = (context as ReactiveWebServerApplicationContext).webServer!!.port
        val base = URI("http://127.0.0.1:$port")
        var jtiCounter = 0
        fun nextJti(): String = B64.encodeToString(ByteArray(16) { (it + (++jtiCounter)).toByte() })

        fun send(
            method: String,
            path: String,
            body: ByteArray? = null,
            headers: Map<String, String> = emptyMap(),
        ): HttpResponse<ByteArray> {
            val builder = HttpRequest.newBuilder(base.resolve(path))
                .timeout(Duration.ofSeconds(10))
                .header("Forwarded", "proto=https;host=\"pid.bg-open-wallet.test\"")
            headers.forEach(builder::header)
            val publisher = if (body == null) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body)
            return client.send(builder.method(method, publisher).build(), HttpResponse.BodyHandlers.ofByteArray())
        }

        val wiaKey = generateP256KeyPair()
        val ordinaryDpopKey = generateP256KeyPair()
        val poaDpopKey = generateP256KeyPair()
        val wiaJwk = PublicJwk.fromKey(wiaKey.public)
        val ordinaryDpopJkt = PublicJwk.fromKey(ordinaryDpopKey.public).thumbprint()
        val poaDpopJkt = PublicJwk.fromKey(poaDpopKey.public).thumbprint()

        val wia = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("typ", CanonicalPidProfile.wiaType)
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(wiaSignerCert.encoded))),
            JSON.createObjectNode()
                .set(
                    "client_status",
                    JSON.createObjectNode()
                        .put("exp", attestationExpiry.epochSecond)
                        .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 7).put("uri", wiaStatusUri))),
                )
                .set("cnf", JSON.createObjectNode().set("jwk", wiaJwk.canonicalNode()))
                .put("exp", now.plusSeconds(600).epochSecond)
                .put("sub", CanonicalPidProfile.clientId)
                .put("wallet_link", CanonicalPidProfile.walletLink)
                .put("wallet_name", CanonicalPidProfile.walletName)
                .put("wallet_solution_certification_information", CanonicalPidProfile.walletCertificationUri)
                .put("wallet_version", "1.0.0-batch-test"),
            wiaSignerKey,
        )

        fun wiaPop(): String = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaPopType),
            JSON.createObjectNode()
                .put("aud", CanonicalPidProfile.authorizationServerIssuer)
                .put("iat", now.epochSecond)
                .put("iss", CanonicalPidProfile.clientId)
                .put("jti", nextJti()),
            wiaKey,
        )

        fun poaDpop(endpoint: String): String = Jose.sign(
            JSON.createObjectNode()
                .put("alg", CanonicalPidProfile.poaDpopAlgorithm)
                .set("jwk", PublicJwk.fromKey(poaDpopKey.public).canonicalNode())
                .put("typ", CanonicalPidProfile.poaDpopProofType),
            JSON.createObjectNode()
                .put("aud", CanonicalPidProfile.authorizationServerIssuer)
                .put("client_id", CanonicalPidProfile.clientId)
                .put("htm", "POST")
                .put("htu", endpoint)
                .put("iat", now.epochSecond)
                .put("jti", nextJti())
                .put("ordinary_transaction_dpop_jkt", ordinaryDpopJkt)
                .put("profile_id", CanonicalPidProfile.profileId)
                .put("proof_of_age_replenishment_dpop_jkt", poaDpopJkt)
                .put("run_id", runId)
                .put("scope", CanonicalPidProfile.proofOfAgeScope),
            poaDpopKey,
        )

        fun dpop(endpoint: String, accessToken: String? = null): String {
            val payload = JSON.createObjectNode()
                .put("htm", "POST")
                .put("htu", endpoint)
                .put("iat", now.epochSecond)
                .put("jti", nextJti())
            if (accessToken != null) payload.put("ath", sha256B64(accessToken))
            return Jose.sign(
                JSON.createObjectNode()
                    .put("alg", "ES256")
                    .set("jwk", PublicJwk.fromKey(ordinaryDpopKey.public).canonicalNode())
                    .put("typ", CanonicalPidProfile.dpopType),
                payload,
                ordinaryDpopKey,
            )
        }

        fun formEncode(values: Map<String, String>): ByteArray = values.entries
            .joinToString("&") { "${URLEncoder.encode(it.key, StandardCharsets.UTF_8)}=${URLEncoder.encode(it.value, StandardCharsets.UTF_8)}" }
            .toByteArray(StandardCharsets.US_ASCII)

        // 1. PAR -> Authorize -> Token over real HTTP
        val verifier = "batch-http-verifier-" + B64.encodeToString(ByteArray(24) { 3 })
        val state = B64.encodeToString(ByteArray(32) { 5 })
        val parEndpoint = service.oauthEndpoint(runId, "par")
        val parRes = send(
            "POST",
            "/oauth/$runId/par",
            formEncode(
                linkedMapOf(
                    "client_id" to CanonicalPidProfile.clientId,
                    "code_challenge" to sha256B64(verifier),
                    "code_challenge_method" to "S256",
                    "dpop_jkt" to ordinaryDpopJkt,
                    "proof_of_age_replenishment_dpop_jkt" to poaDpopJkt,
                    "proof_of_age_replenishment_dpop_proof" to poaDpop(parEndpoint),
                    "redirect_uri" to CanonicalPidProfile.androidRedirectUri,
                    "response_type" to "code",
                    "scope" to listOf(CanonicalPidProfile.mdoc.scope, CanonicalPidProfile.sdJwt.scope, CanonicalPidProfile.proofOfAgeScope).joinToString(" "),
                    "state" to state,
                ),
            ),
            mapOf(
                "Content-Type" to "application/x-www-form-urlencoded",
                "OAuth-Client-Attestation" to wia,
                "OAuth-Client-Attestation-PoP" to wiaPop(),
            ),
        )
        check(parRes.statusCode() == 200) { "PAR failed: ${parRes.statusCode()} ${String(parRes.body())}" }
        val requestUri = JSON.readTree(parRes.body())["request_uri"].asString()

        val authRes = send(
            "GET",
            "/oauth/$runId/authorize?client_id=${URLEncoder.encode(CanonicalPidProfile.clientId, StandardCharsets.UTF_8)}" +
                "&proof_of_age_replenishment_consent=granted-consent&request_uri=${URLEncoder.encode(requestUri, StandardCharsets.UTF_8)}",
        )
        check(authRes.statusCode() == 302) { "authorize failed: ${authRes.statusCode()}" }
        val location = URI(authRes.headers().firstValue("Location").orElseThrow())
        val code = location.rawQuery.split('&').first { it.startsWith("code=") }.substringAfter("code=")

        val tokenEndpoint = service.oauthEndpoint(runId, "token")
        val tokenRes = send(
            "POST",
            "/oauth/$runId/token",
            formEncode(
                linkedMapOf(
                    "client_id" to CanonicalPidProfile.clientId,
                    "code" to code,
                    "code_verifier" to verifier,
                    "grant_type" to "authorization_code",
                    "proof_of_age_replenishment_dpop_proof" to poaDpop(tokenEndpoint),
                    "redirect_uri" to CanonicalPidProfile.androidRedirectUri,
                ),
            ),
            mapOf(
                "Content-Type" to "application/x-www-form-urlencoded",
                "OAuth-Client-Attestation" to wia,
                "OAuth-Client-Attestation-PoP" to wiaPop(),
                "DPoP" to dpop(tokenEndpoint),
            ),
        )
        check(tokenRes.statusCode() == 200) { "token failed: ${tokenRes.statusCode()} ${String(tokenRes.body())}" }
        val accessToken = JSON.readTree(tokenRes.body())["access_token"].asString()

        fun fetchNonce(): String {
            val res = send("POST", "/openid4vci/$runId/nonce", ByteArray(0))
            check(res.statusCode() == 200) { "nonce failed: ${res.statusCode()}" }
            return JSON.readTree(res.body())["c_nonce"].asString()
        }

        val batchEndpoint = service.batchCredentialEndpoint(runId)

        fun postBatch(
            targetRunId: String = runId,
            body: ByteArray,
            headers: Map<String, String> = mapOf(
                "Content-Type" to "application/json",
                "Accept" to "application/json",
                "Authorization" to "DPoP $accessToken",
                "DPoP" to dpop(service.batchCredentialEndpoint(targetRunId), accessToken),
                "OAuth-Client-Attestation" to wia,
            ),
        ): HttpResponse<ByteArray> = send("POST", "/openid4vci/$targetRunId/pid-batch-credential", body, headers)

        fun batchPayload(configId: String, nonce: String, keys: List<PublicJwk>): ByteArray {
            val arr = JSON.createArrayNode()
            keys.forEach { arr.add(it.canonicalNode()) }
            return JSON.writeValueAsBytes(
                JSON.createObjectNode()
                    .put("credential_configuration_id", configId)
                    .put("nonce", nonce)
                    .set("holder_public_keys", arr),
            )
        }

        // 2. Issue batch of 10 single-use mDoc PIDs over HTTP POST /openid4vci/{runId}/pid-batch-credential
        val mdocNonce = fetchNonce()
        val mdocKeys = List(10) { PublicJwk.fromKey(generateP256KeyPair().public) }
        val mdocRes = postBatch(body = batchPayload("bgow_pid_mdoc", mdocNonce, mdocKeys))
        check(mdocRes.statusCode() == 200) { "mDoc batch failed: ${mdocRes.statusCode()} ${String(mdocRes.body())}" }
        val mdocBody = JSON.readTree(mdocRes.body())
        check(mdocBody["format"].asString() == "mso_mdoc")
        check(mdocBody["single_use"].asBoolean())
        check(mdocBody["issued_count"].asInt() == 10)
        check(mdocBody["batch_id"].asString().startsWith("batch-"))
        val mdocCreds = mdocBody["credentials"]
        check(mdocCreds.isArray && mdocCreds.size() == 10)

        val seenInstanceIds = mutableSetOf<String>()
        val seenSignatures = mutableSetOf<String>()
        val seenStatusIndices = mutableSetOf<Int>()
        for (i in 0 until 10) {
            val item = mdocCreds[i]
            check(item["max_uses"].asInt() == 1)
            check(seenInstanceIds.add(item["instance_id"].asString()))
            val statusIdx = item["status_index"].asInt()
            val statusUri = item["status_uri"].asString()
            check(seenStatusIndices.add(statusIdx))
            check(statusUri.contains("/$runId/"))

            val rawCbor = decodeBase64UrlNoPadding(item["credential"].asString())
            val issuerSigned = CBORObject.DecodeFromBytes(rawCbor)
            val sign1 = Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as Sign1Message
            check(sign1.validate(OneKey(ds.publicKey, null))) { "HTTP mDoc signature invalid at index $i" }
            check(seenSignatures.add(B64.encodeToString(issuerSigned["issuerAuth"][3].GetByteString())))
            val mso = CBORObject.DecodeFromBytes(CBORObject.DecodeFromBytes(sign1.GetContent()).GetByteString())
            val dk = mso["deviceKeyInfo"]["deviceKey"]
            val boundJwk = PublicJwk("P-256", "EC", B64.encodeToString(dk[-2].GetByteString()), B64.encodeToString(dk[-3].GetByteString()))
            check(boundJwk == mdocKeys[i])
            check(mso["status"]["status_list"]["idx"].AsInt32() == statusIdx)
            check(mso["status"]["status_list"]["uri"].AsString() == statusUri)
        }

        // 3. Issue batch of 10 single-use SD-JWT PIDs over HTTP POST /openid4vci/{runId}/pid-batch-credential
        val sdNonce = fetchNonce()
        val sdKeys = List(10) { PublicJwk.fromKey(generateP256KeyPair().public) }
        val sdRes = postBatch(body = batchPayload("bgow_pid_sd_jwt", sdNonce, sdKeys))
        check(sdRes.statusCode() == 200) { "SD-JWT batch failed: ${sdRes.statusCode()} ${String(sdRes.body())}" }
        val sdBody = JSON.readTree(sdRes.body())
        check(sdBody["format"].asString() == "dc+sd-jwt")
        check(sdBody["single_use"].asBoolean())
        check(sdBody["issued_count"].asInt() == 10)
        val sdCreds = sdBody["credentials"]
        check(sdCreds.isArray && sdCreds.size() == 10)
        val seenSdSigs = mutableSetOf<String>()
        for (i in 0 until 10) {
            val rawSd = sdCreds[i]["credential"].asString()
            val parts = rawSd.split('~')
            check(parts.size >= 3 && parts.last().isEmpty())
            val jws = Jose.decode(parts[0])
            Jose.verify(jws, sdLeaf.publicKey)
            check(seenSdSigs.add(B64.encodeToString(jws.signature())))
            check(PublicJwk.from(jws.payload["cnf"]["jwk"]) == sdKeys[i])
        }

        // 4. Negative HTTP 400 tests
        // 4a. Duplicate keys in batch -> 400 invalid_proof
        val dupKey = PublicJwk.fromKey(generateP256KeyPair().public)
        val dupRes = postBatch(body = batchPayload("bgow_pid_mdoc", fetchNonce(), listOf(dupKey, dupKey)))
        check(dupRes.statusCode() == 400) { "expected 400 for duplicate keys, got ${dupRes.statusCode()}" }
        check(JSON.readTree(dupRes.body())["error"].asString() == "invalid_proof")

        // 4b. Batch size 0 -> 400 invalid_credential_request
        val emptyRes = postBatch(body = batchPayload("bgow_pid_mdoc", fetchNonce(), emptyList()))
        check(emptyRes.statusCode() == 400) { "expected 400 for batch size 0, got ${emptyRes.statusCode()}" }
        check(JSON.readTree(emptyRes.body())["error"].asString() == "invalid_credential_request")

        // 4c. Batch size 31 -> 400 invalid_credential_request
        val overRes = postBatch(body = batchPayload("bgow_pid_mdoc", fetchNonce(), List(31) { PublicJwk.fromKey(generateP256KeyPair().public) }))
        check(overRes.statusCode() == 400) { "expected 400 for batch size 31, got ${overRes.statusCode()}" }
        check(JSON.readTree(overRes.body())["error"].asString() == "invalid_credential_request")

        // 4d. Invalid runId -> 400 invalid_credential_request
        val wrongRunId = B64.encodeToString(ByteArray(16) { 0x42 })
        val wrongRunRes = postBatch(
            targetRunId = wrongRunId,
            body = batchPayload("bgow_pid_mdoc", fetchNonce(), listOf(PublicJwk.fromKey(generateP256KeyPair().public))),
        )
        check(wrongRunRes.statusCode() == 400) { "expected 400 for wrong runId, got ${wrongRunRes.statusCode()}" }
        check(JSON.readTree(wrongRunRes.body())["error"].asString() == "invalid_credential_request")

        // 4e. Replayed nonce -> 400 invalid_proof
        val replayRes = postBatch(body = batchPayload("bgow_pid_mdoc", mdocNonce, listOf(PublicJwk.fromKey(generateP256KeyPair().public))))
        check(replayRes.statusCode() == 400) { "expected 400 for replayed nonce, got ${replayRes.statusCode()}" }
        check(JSON.readTree(replayRes.body())["error"].asString() == "invalid_proof")

        // 4f. Unknown field -> 400 invalid_credential_request
        val extraFieldBody = JSON.writeValueAsBytes(
            JSON.createObjectNode()
                .put("credential_configuration_id", "bgow_pid_mdoc")
                .put("nonce", fetchNonce())
                .put("unexpected_field", "boom")
                .set("holder_public_keys", JSON.createArrayNode().add(PublicJwk.fromKey(generateP256KeyPair().public).canonicalNode())),
        )
        val extraFieldRes = postBatch(body = extraFieldBody)
        check(extraFieldRes.statusCode() == 400) { "expected 400 for unknown field, got ${extraFieldRes.statusCode()}" }
        check(JSON.readTree(extraFieldRes.body())["error"].asString() == "invalid_credential_request")

        // 4g. Missing OAuth-Client-Attestation header -> 400 invalid_proof
        val noWiaRes = postBatch(
            body = batchPayload("bgow_pid_mdoc", fetchNonce(), listOf(PublicJwk.fromKey(generateP256KeyPair().public))),
            headers = mapOf(
                "Content-Type" to "application/json",
                "Accept" to "application/json",
                "Authorization" to "DPoP $accessToken",
                "DPoP" to dpop(batchEndpoint, accessToken),
            ),
        )
        check(noWiaRes.statusCode() == 400) { "expected 400 for missing WIA, got ${noWiaRes.statusCode()}" }
        check(JSON.readTree(noWiaRes.body())["error"].asString() == "invalid_proof")
    } finally {
        client.close()
        context.close()
    }
}
