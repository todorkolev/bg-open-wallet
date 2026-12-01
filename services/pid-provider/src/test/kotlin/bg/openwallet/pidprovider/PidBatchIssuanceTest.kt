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
import java.math.BigInteger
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
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date

internal fun runPidBatchIssuanceTests() {
    testBatchMdocPidIssuanceUnlinkable()
    testBatchSdJwtPidIssuanceUnlinkable()
    testBatchPidNegativeRejectionsAndRevocation()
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
