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
    val mdocIssuer: MdocIssuer,
    val sdJwtIssuer: SdJwtIssuer,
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
    return BatchTestEnvironment(now, clock, runId, iaca, ds, sdRoot, sdLeaf, record, engine, mdocIssuer, sdJwtIssuer)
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
    val observedIssuedAt = mutableListOf<Long>()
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

        // M1: per-instance iat == nbf, always an exact UTC day boundary inside the backdate window, never
        // a second-precision fallback (the env record became valid only 60 s before issuance).
        val iat = jws.payload["iat"].asLong()
        check(jws.payload["nbf"].asLong() == iat) { "nbf must equal iat at ordinal $ordinal" }
        check(Math.floorMod(iat, PidBatchIssuanceEngine.SD_JWT_TIME_GRANULARITY_SECONDS) == 0L) {
            "iat must be an exact UTC day boundary at ordinal $ordinal: $iat"
        }
        check(iat <= env.now.epochSecond &&
            iat > env.now.epochSecond - PidBatchIssuanceEngine.SD_JWT_BACKDATE_DAYS * PidBatchIssuanceEngine.SD_JWT_TIME_GRANULARITY_SECONDS) {
            "iat outside the backdate window at ordinal $ordinal: $iat"
        }
        // A-M6: exp is coarsened to a UTC day boundary that never exceeds the record's validity.
        val exp = jws.payload["exp"].asLong()
        check(Math.floorMod(exp, SdJwtIssuer.SD_JWT_EXPIRY_GRANULARITY_SECONDS) == 0L &&
            exp <= env.record.validUntil.epochSecond && exp > iat) { "exp must be a day boundary at ordinal $ordinal: $exp" }
        observedIssuedAt.add(iat)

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
    // A record activated within the issuance day has exactly one eligible day boundary: siblings share that
    // coarse day (which carries no per-instance or time-of-day information) rather than distinct seconds.
    check(observedIssuedAt.toSet() == setOf(env.now.epochSecond - Math.floorMod(env.now.epochSecond, PidBatchIssuanceEngine.SD_JWT_TIME_GRANULARITY_SECONDS))) {
        "same-day batch SD-JWT instances must all carry the issuance day boundary: $observedIssuedAt"
    }
    testBatchTrackingBounded(env)
}

/** L3: in-memory batch tracking is bounded; committed batches retire oldest, engine-only issuance fails closed. */
private fun testBatchTrackingBounded(env: BatchTestEnvironment) {
    val day0 = PidBatchIssuanceEngine.SD_JWT_TIME_GRANULARITY_SECONDS
    val issuanceDay = env.now.epochSecond - Math.floorMod(env.now.epochSecond, day0)
    val drawn = (0 until 200).map { env.engine.sdJwtInstanceTime(env.record, env.now).epochSecond }
    check(drawn.all { it == issuanceDay }) { "same-day record must floor to the issuance day boundary: ${drawn.toSet()}" }
    // M1 regression: validFrom only a few seconds before issuance still yields exact UTC-day iat/nbf, never a
    // second-precision fallback inside [validFrom, issuedAt].
    for (offset in listOf(1L, 3L, 5L, 59L)) {
        val issuedAt = env.now.plusSeconds(offset * 13)
        val fresh = syntheticCanonicalRecord(
            "batch-tx-fresh-$offset", issuedAt.minusSeconds(offset), issuedAt.minusSeconds(offset), issuedAt.plusSeconds(20 * day0),
        )
        val freshDraws = (0 until 100).map { env.engine.sdJwtInstanceTime(fresh, issuedAt).epochSecond }
        check(freshDraws.all { it % 86_400L == 0L && it == issuedAt.epochSecond - Math.floorMod(issuedAt.epochSecond, day0) }) {
            "validFrom ${offset}s before issuance leaked a non-day-floored iat/nbf: ${freshDraws.toSet()}"
        }
        val keys = List(3) { PublicJwk.fromKey(generateP256KeyPair().public) }
        env.engine.buildBatchCredentials(
            fresh, PidConfiguration.SD_JWT, keys,
            keys.indices.map { StatusReference(900 + it, "https://pid.bg-open-wallet.test/status/fresh-$offset") }, issuedAt,
        ).forEach { instance ->
            val jws = Jose.decode(instance.encodedCredential.bytes().toString(Charsets.US_ASCII).substringBefore('~'))
            val iat = jws.payload["iat"].asLong()
            val nbf = jws.payload["nbf"].asLong()
            check(iat % 86_400L == 0L && nbf == iat && iat <= issuedAt.epochSecond) {
                "batch SD-JWT iat/nbf not UTC day-floored for validFrom ${offset}s before issuance: iat=$iat nbf=$nbf"
            }
        }
    }
    // Coarsening: a long-valid record still never exposes the exact issuance second as a constant.
    val longRecord = syntheticCanonicalRecord(
        "batch-tx-long", env.now.minusSeconds(86_400), env.now.minusSeconds(86_400), env.now.plusSeconds(86_400), "1990-02-03",
    )
    val day = PidBatchIssuanceEngine.SD_JWT_TIME_GRANULARITY_SECONDS
    val issuedLong = env.now.plusSeconds(17)
    val coarseDraws = (0 until 200).map { env.engine.sdJwtInstanceTime(longRecord, issuedLong).epochSecond }
    check(coarseDraws.all { Math.floorMod(it, day) == 0L && it <= issuedLong.epochSecond && it >= longRecord.validFrom.epochSecond }) {
        "coarsened SD-JWT time must be a UTC day boundary inside [validFrom, issuance]: $coarseDraws"
    }
    // A-M6: with several eligible day boundaries the drawn day itself is randomized across the backdate window.
    val multiDayRecord = syntheticCanonicalRecord(
        "batch-tx-multi-day", env.now.minusSeconds(10 * day), env.now.minusSeconds(10 * day), env.now.plusSeconds(10 * day), "1990-02-03",
    )
    val multiDayDraws = (0 until 200).map { env.engine.sdJwtInstanceTime(multiDayRecord, issuedLong).epochSecond }
    val latestBoundary = issuedLong.epochSecond - Math.floorMod(issuedLong.epochSecond, day)
    check(multiDayDraws.all { Math.floorMod(it, day) == 0L && it <= latestBoundary &&
        it > latestBoundary - PidBatchIssuanceEngine.SD_JWT_BACKDATE_DAYS * day }) {
        "multi-day SD-JWT time escaped the backdate window: $multiDayDraws"
    }
    check(multiDayDraws.toSet().size == PidBatchIssuanceEngine.SD_JWT_BACKDATE_DAYS.toInt()) {
        "multi-day SD-JWT time must randomize the day: ${multiDayDraws.toSet()}"
    }

    val engine = PidBatchIssuanceEngine(
        mdocIssuer = env.mdocIssuer,
        sdJwtIssuer = env.sdJwtIssuer,
        runId = env.runId,
        clock = env.clock,
        maxTrackedBatches = 2,
    )
    fun committed(name: String): PidBatchResponse {
        val keys = List(2) { PublicJwk.fromKey(generateP256KeyPair().public) }
        val instances = engine.buildBatchCredentials(
            env.record, PidConfiguration.SD_JWT, keys,
            keys.indices.map { StatusReference(it + 1, "https://pid.bg-open-wallet.test/status/$name") }, env.now,
        )
        return engine.recordCommittedBatch("tx-$name", PidConfiguration.SD_JWT, "nonce-$name", instances)
    }
    val first = committed("one")
    committed("two")
    val third = committed("three")
    check(engine.trackedBatchCount() == 2) { "tracked batches exceeded the bound" }
    check(runCatching { engine.statusReferencesForBatch(first.batchId) }.exceptionOrNull() is ProtocolFailure) {
        "oldest committed batch must be retired from the bounded index"
    }
    check(engine.statusReferencesForBatch(third.batchId).size == 2)
    val refused = runCatching {
        engine.issueBatch(
            env.record,
            PidBatchRequest(
                transactionId = "tx-engine-only",
                format = PidConfiguration.SD_JWT,
                holderPublicKeys = List(2) { generateP256KeyPair().public as ECPublicKey },
                wiaThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint(),
                dpopThumbprint = PublicJwk.fromKey(generateP256KeyPair().public).thumbprint(),
                nonce = "nonce-engine-only",
            ),
        )
    }.exceptionOrNull() as? ProtocolFailure
    check(refused?.reason == FailureReason.NONCE_CAPACITY) { "engine-only issuance at tracking capacity must fail closed" }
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
    val pidOrigin = configuredPidPublicOrigin(mapOf(
        "BGOW_ENVIRONMENT" to "production",
        "BGOW_PID_PUBLIC_ORIGIN" to "https://pid.bg-open-wallet.bg:443",
    ))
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
    val kaSignerCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            walletRootName, BigInteger.valueOf(22), Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(50L * 24 * 3600)), X500Name("CN=BGOW Batch HTTP KA Signer"), kaSignerKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kaSignerKey.public))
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
    val store = PidStateStore(MemoryPidPersistence())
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
        store = store,
        attestationProfile = profile,
        poaGrantKey = generateP256KeyPair(),
        poaTokenKey = generateP256KeyPair(),
        walletCleanup = WalletCleanup { error("unexpected cleanup") },
        consentAuthority = PoaConsentAuthority { decision, _ -> sha256Hex(decision.toByteArray(StandardCharsets.UTF_8)) },
        unitInvalidationAuthority = UnitInvalidationAuthority { _, _ -> error("unexpected invalidation") },
        attestationSignerTrust = attestationTrust,
        attestationStatusResolver = statusResolver,
        plannedTeardown = teardown,
        publicOrigin = pidOrigin,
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
        fun nextJti(): String {
            val seq = ++jtiCounter
            val bytes = ByteArray(16)
            bytes[0] = (seq ushr 24).toByte()
            bytes[1] = (seq ushr 16).toByte()
            bytes[2] = (seq ushr 8).toByte()
            bytes[3] = seq.toByte()
            return B64.encodeToString(bytes)
        }

        fun send(
            method: String,
            path: String,
            body: ByteArray? = null,
            headers: Map<String, String> = emptyMap(),
        ): HttpResponse<ByteArray> {
            val builder = HttpRequest.newBuilder(base.resolve(path))
                .timeout(Duration.ofSeconds(10))
                .header("Forwarded", "proto=https;host=\"${URI(pidOrigin).host}\"")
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
                .put("aud", pidOrigin)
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
                .put("aud", pidOrigin)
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

        fun buildKeyAttestation(
            nonce: String,
            keys: List<PublicJwk>,
            signerKey: KeyPair = kaSignerKey,
            signerCert: X509Certificate = kaSignerCert,
        ): String {
            val attested = JSON.createArrayNode()
            keys.forEach { attested.add(it.canonicalNode()) }
            return Jose.sign(
                JSON.createObjectNode()
                    .put("alg", "ES256")
                    .put("typ", CanonicalPidProfile.kaType)
                    .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(signerCert.encoded))),
                JSON.createObjectNode()
                    .set("attested_keys", attested)
                    .put("certification", CanonicalPidProfile.keyCertificationUri)
                    .put("exp", now.plusSeconds(600).epochSecond)
                    .put("iat", now.epochSecond)
                    .set("key_storage", JSON.createArrayNode().add(CanonicalPidProfile.keyStorage))
                    .set(
                        "key_storage_status",
                        JSON.createObjectNode()
                            .put("exp", attestationExpiry.epochSecond)
                            .set(
                                "status",
                                JSON.createObjectNode().set(
                                    "status_list",
                                    JSON.createObjectNode().put("idx", 11).put("uri", kaStatusUri),
                                ),
                            ),
                    )
                    .put("nonce", nonce)
                    .set("user_authentication", JSON.createArrayNode().add(CanonicalPidProfile.userAuthentication)),
                signerKey,
            )
        }

        fun buildProofJwt(
            holderKeyPair: KeyPair,
            nonce: String,
            kaCompact: String?,
            extraHeader: Pair<String, String>? = null,
        ): String {
            val header = JSON.createObjectNode()
                .put("alg", "ES256")
                .set("jwk", PublicJwk.fromKey(holderKeyPair.public).canonicalNode())
                .put("typ", CanonicalPidProfile.credentialProofType)
            if (kaCompact != null) header.put("key_attestation", kaCompact)
            if (extraHeader != null) header.put(extraHeader.first, extraHeader.second)
            val payload = JSON.createObjectNode()
                .put("aud", pidOrigin)
                .put("iat", now.epochSecond)
                .put("nonce", nonce)
            return Jose.sign(header, payload, holderKeyPair)
        }

        fun batchProofsPayload(
            configId: String,
            nonce: String,
            keyPairs: List<KeyPair>,
            kaKeysOverride: List<PublicJwk>? = null,
            kaSignerKeyOverride: KeyPair = kaSignerKey,
            kaSignerCertOverride: X509Certificate = kaSignerCert,
            omitKa: Boolean = false,
            extraHeader: Pair<String, String>? = null,
        ): ByteArray {
            val jwks = keyPairs.map { PublicJwk.fromKey(it.public) }
            val ka = if (omitKa) null else buildKeyAttestation(nonce, kaKeysOverride ?: jwks, kaSignerKeyOverride, kaSignerCertOverride)
            val arr = JSON.createArrayNode()
            keyPairs.forEach { kp -> arr.add(buildProofJwt(kp, nonce, ka, extraHeader)) }
            return JSON.writeValueAsBytes(
                JSON.createObjectNode()
                    .put("credential_configuration_id", configId)
                    .set("proofs", JSON.createObjectNode().set("jwt", arr)),
            )
        }

        fun postBatch(
            targetRunId: String = runId,
            body: ByteArray,
            token: String = accessToken,
            dpopToken: String = dpop(service.batchCredentialEndpoint(targetRunId), token),
            wiaHeader: String? = wia,
            headers: Map<String, String>? = null,
        ): HttpResponse<ByteArray> {
            val effectiveHeaders = headers ?: buildMap {
                put("Content-Type", "application/json")
                put("Accept", "application/json")
                put("Authorization", "DPoP $token")
                put("DPoP", dpopToken)
                if (wiaHeader != null) put("OAuth-Client-Attestation", wiaHeader)
            }
            return send("POST", "/openid4vci/$targetRunId/pid-batch-credential", body, effectiveHeaders)
        }

        // Batch issuance extends an activated pair only; model the completed pair-activation step.
        fun activatePair(token: String) {
            val tx = store.findByAccessToken(token)!!
            tx.state = PairState.ACTIVE
            store.save(tx)
        }

        // Helper to mint a fresh authorized access token for negative tests that need a clean transaction
        fun mintFreshAuthorization(): Pair<String, String> {
            val freshWiaKey = generateP256KeyPair()
            val freshWiaJwk = PublicJwk.fromKey(freshWiaKey.public)
            val freshWia = Jose.sign(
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
                    .set("cnf", JSON.createObjectNode().set("jwk", freshWiaJwk.canonicalNode()))
                    .put("exp", now.plusSeconds(600).epochSecond)
                    .put("sub", CanonicalPidProfile.clientId)
                    .put("wallet_link", CanonicalPidProfile.walletLink)
                    .put("wallet_name", CanonicalPidProfile.walletName)
                    .put("wallet_solution_certification_information", CanonicalPidProfile.walletCertificationUri)
                    .put("wallet_version", "1.0.0-batch-test"),
                wiaSignerKey,
            )
            fun freshWiaPop(): String = Jose.sign(
                JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaPopType),
                JSON.createObjectNode()
                    .put("aud", pidOrigin)
                    .put("iat", now.epochSecond)
                    .put("iss", CanonicalPidProfile.clientId)
                    .put("jti", nextJti()),
                freshWiaKey,
            )
            val v = "batch-http-verifier-" + nextJti()
            val st = B64.encodeToString(ByteArray(32) { (it + jtiCounter).toByte() })
            val pRes = send(
                "POST",
                "/oauth/$runId/par",
                formEncode(
                    linkedMapOf(
                        "client_id" to CanonicalPidProfile.clientId,
                        "code_challenge" to sha256B64(v),
                        "code_challenge_method" to "S256",
                        "dpop_jkt" to ordinaryDpopJkt,
                        "proof_of_age_replenishment_dpop_jkt" to poaDpopJkt,
                        "proof_of_age_replenishment_dpop_proof" to poaDpop(parEndpoint),
                        "redirect_uri" to CanonicalPidProfile.androidRedirectUri,
                        "response_type" to "code",
                        "scope" to listOf(CanonicalPidProfile.mdoc.scope, CanonicalPidProfile.sdJwt.scope, CanonicalPidProfile.proofOfAgeScope).joinToString(" "),
                        "state" to st,
                    ),
                ),
                mapOf(
                    "Content-Type" to "application/x-www-form-urlencoded",
                    "OAuth-Client-Attestation" to freshWia,
                    "OAuth-Client-Attestation-PoP" to freshWiaPop(),
                ),
            )
            check(pRes.statusCode() == 200)
            val rUri = JSON.readTree(pRes.body())["request_uri"].asString()
            val aRes = send(
                "GET",
                "/oauth/$runId/authorize?client_id=${URLEncoder.encode(CanonicalPidProfile.clientId, StandardCharsets.UTF_8)}" +
                    "&proof_of_age_replenishment_consent=granted-consent&request_uri=${URLEncoder.encode(rUri, StandardCharsets.UTF_8)}",
            )
            check(aRes.statusCode() == 302)
            val c = URI(aRes.headers().firstValue("Location").orElseThrow()).rawQuery.split('&').first { it.startsWith("code=") }.substringAfter("code=")
            val tRes = send(
                "POST",
                "/oauth/$runId/token",
                formEncode(
                    linkedMapOf(
                        "client_id" to CanonicalPidProfile.clientId,
                        "code" to c,
                        "code_verifier" to v,
                        "grant_type" to "authorization_code",
                        "proof_of_age_replenishment_dpop_proof" to poaDpop(tokenEndpoint),
                        "redirect_uri" to CanonicalPidProfile.androidRedirectUri,
                    ),
                ),
                mapOf(
                    "Content-Type" to "application/x-www-form-urlencoded",
                    "OAuth-Client-Attestation" to freshWia,
                    "OAuth-Client-Attestation-PoP" to freshWiaPop(),
                    "DPoP" to dpop(tokenEndpoint),
                ),
            )
            check(tRes.statusCode() == 200)
            val freshToken = JSON.readTree(tRes.body())["access_token"].asString()
            activatePair(freshToken)
            return freshToken to freshWia
        }

        // M5: a pair that has only reached READY_TO_ISSUE (token issued, pair not yet atomically activated)
        // MUST NOT mint batch instances on /pid-batch-credential.
        check(store.findByAccessToken(accessToken)!!.state == PairState.READY_TO_ISSUE)
        val readyRes = postBatch(body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), List(2) { generateP256KeyPair() }))
        check(readyRes.statusCode() in 400..499) {
            "READY_TO_ISSUE pair minted a batch: ${readyRes.statusCode()} ${String(readyRes.body())}"
        }
        store.findByAccessToken(accessToken)!!.let { tx ->
            check(tx.state == PairState.READY_TO_ISSUE && tx.batchIssuedFormats.isEmpty() && tx.usedTargetKeys.isEmpty()) {
                "READY_TO_ISSUE batch refusal changed the pair: ${tx.state} ${tx.batchIssuedFormats}"
            }
        }
        val readyFailure = try {
            service.issueBatchCredential(
                BatchCredentialCommand(
                    runId = runId,
                    endpoint = batchEndpoint,
                    accessToken = accessToken,
                    dpop = dpop(batchEndpoint, accessToken),
                    clientAttestation = wia,
                    configuration = PidConfiguration.SD_JWT,
                    proofs = listOf("unparsed.proof.jwt"),
                ),
            )
            error("READY_TO_ISSUE pair accepted a batch")
        } catch (failure: ProtocolFailure) {
            failure
        }
        check(readyFailure.reason == FailureReason.PENDING) { "expected PENDING for READY_TO_ISSUE batch, got ${readyFailure.reason}" }
        activatePair(accessToken)

        val basicNonce = fetchNonce()
        val basicHolder = generateP256KeyPair()
        val basicKa = Jose.decode(buildKeyAttestation(basicNonce, listOf(PublicJwk.fromKey(basicHolder.public))))
        basicKa.payload.set("key_storage", JSON.createArrayNode().add(PidKeyAssurance.BASIC.wireValue))
        basicKa.payload.set("user_authentication", JSON.createArrayNode().add(PidKeyAssurance.BASIC.wireValue))
        val basicProof = buildProofJwt(basicHolder, basicNonce, Jose.sign(basicKa.header, basicKa.payload, kaSignerKey))
        val basicBody = Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", "bgow_pid_mdoc")
            .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(basicProof))))
        val insufficient = postBatch(body = basicBody)
        check(insufficient.statusCode() == 400 && JSON.readTree(insufficient.body())["error"].asString() == "INSUFFICIENT_KEY_ASSURANCE")

        // 2. Issue batch of 10 single-use mDoc PIDs over HTTP POST with signed proofs.jwt + key_attestation
        val mdocNonce = fetchNonce()
        val mdocKeyPairs = List(10) { generateP256KeyPair() }
        val mdocKeys = mdocKeyPairs.map { PublicJwk.fromKey(it.public) }
        val mdocDpop = dpop(batchEndpoint, accessToken)
        val mdocRes = postBatch(body = batchProofsPayload("bgow_pid_mdoc", mdocNonce, mdocKeyPairs), dpopToken = mdocDpop)
        check(mdocRes.statusCode() == 200) { "mDoc batch failed: ${mdocRes.statusCode()} ${String(mdocRes.body())}" }
        // H-2: Nonce MUST be marked used in PidStateStore!
        check(store.loadNonce(mdocNonce)?.used == true) { "Batch issuance must consume c_nonce in PidStateStore" }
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

        // H-2: Replaying the exact same DPoP proof must fail with HTTP 401 invalid_dpop_proof
        val replayDpopRes = postBatch(
            body = batchProofsPayload("bgow_pid_sd_jwt", fetchNonce(), listOf(generateP256KeyPair())),
            dpopToken = mdocDpop,
        )
        check(replayDpopRes.statusCode() == 401) { "expected 401 for replayed DPoP, got ${replayDpopRes.statusCode()}" }
        check(JSON.readTree(replayDpopRes.body())["error"].asString() == "invalid_dpop_proof")

        // H-3: Second mDoc batch on the same access token exceeds per-format quota -> 400
        val secondMdocBatchRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair())),
        )
        check(secondMdocBatchRes.statusCode() == 400) { "expected 400 for duplicate mDoc batch quota, got ${secondMdocBatchRes.statusCode()}" }

        // H-2: Cross-endpoint key reuse: reusing an mDoc batch key in SD-JWT batch -> 400 invalid_proof
        val reuseCrossFormatRes = postBatch(
            body = batchProofsPayload("bgow_pid_sd_jwt", fetchNonce(), listOf(mdocKeyPairs[0])),
        )
        check(reuseCrossFormatRes.statusCode() == 400) { "expected 400 for cross-batch key reuse, got ${reuseCrossFormatRes.statusCode()}" }
        check(JSON.readTree(reuseCrossFormatRes.body())["error"].asString() == "invalid_proof")

        // 3. Issue batch of 10 single-use SD-JWT PIDs over HTTP POST with signed proofs.jwt + key_attestation
        val sdNonce = fetchNonce()
        val sdKeyPairs = List(10) { generateP256KeyPair() }
        val sdKeys = sdKeyPairs.map { PublicJwk.fromKey(it.public) }
        val sdRes = postBatch(body = batchProofsPayload("bgow_pid_sd_jwt", sdNonce, sdKeyPairs))
        check(sdRes.statusCode() == 200) { "SD-JWT batch failed: ${sdRes.statusCode()} ${String(sdRes.body())}" }
        check(store.loadNonce(sdNonce)?.used == true) { "SD-JWT batch issuance must consume c_nonce in PidStateStore" }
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
            check(jws.payload["iss"].asString() == pidOrigin)
            check(seenSdSigs.add(B64.encodeToString(jws.signature())))
            check(PublicJwk.from(jws.payload["cnf"]["jwk"]) == sdKeys[i])
        }

        // 4. Negative security regression tests on a fresh authorization (C-2, H-2, H-3, H-4, L-2)
        val (freshToken, freshWia) = mintFreshAuthorization()

        // 4a. C-2: Unsigned holder_public_keys MUST be rejected (400)
        val unsignedHolderKeysBody = JSON.writeValueAsBytes(
            JSON.createObjectNode()
                .put("credential_configuration_id", "bgow_pid_mdoc")
                .put("nonce", fetchNonce())
                .set("holder_public_keys", JSON.createArrayNode().add(PublicJwk.fromKey(generateP256KeyPair().public).canonicalNode())),
        )
        val unsignedHolderKeysRes = postBatch(body = unsignedHolderKeysBody, token = freshToken, wiaHeader = freshWia)
        check(unsignedHolderKeysRes.statusCode() == 400) { "unsigned holder_public_keys must be rejected" }

        // 4b. C-2: Unsigned proofs.jwk MUST be rejected (400)
        val unsignedProofsJwkBody = JSON.writeValueAsBytes(
            JSON.createObjectNode()
                .put("credential_configuration_id", "bgow_pid_mdoc")
                .put("nonce", fetchNonce())
                .set("proofs", JSON.createObjectNode().set("jwk", JSON.createArrayNode().add(PublicJwk.fromKey(generateP256KeyPair().public).canonicalNode()))),
        )
        val unsignedProofsJwkRes = postBatch(body = unsignedProofsJwkBody, token = freshToken, wiaHeader = freshWia)
        check(unsignedProofsJwkRes.statusCode() == 400) { "unsigned proofs.jwk must be rejected" }

        // 4c. C-2: proofs.jwt WITHOUT key_attestation MUST be rejected (400)
        val noKaRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair()), omitKa = true),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(noKaRes.statusCode() == 400) { "proofs.jwt without key_attestation must be rejected, got ${noKaRes.statusCode()}" }

        // 4d. C-2: proofs.jwt with untrusted/rogue key_attestation signer MUST be rejected (400)
        val rogueKaKey = generateP256KeyPair()
        val rogueKaCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
            JcaX509v3CertificateBuilder(
                walletRootName, BigInteger.valueOf(99), Date.from(activation.minusSeconds(1800)),
                Date.from(activation.plusSeconds(50L * 24 * 3600)), X500Name("CN=Rogue KA"), rogueKaKey.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rogueKaKey.private)),
        )
        val rogueKaRes = postBatch(
            body = batchProofsPayload(
                "bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair()),
                kaSignerKeyOverride = rogueKaKey, kaSignerCertOverride = rogueKaCert,
            ),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(rogueKaRes.statusCode() == 400) { "rogue KA signer must be rejected, got ${rogueKaRes.statusCode()}" }

        // 4e. C-2: proofs.jwt where KA attested_keys does not cover all batch keys -> 400
        val partialKaKeys = listOf(generateP256KeyPair(), generateP256KeyPair())
        val partialKaRes = postBatch(
            body = batchProofsPayload(
                "bgow_pid_mdoc", fetchNonce(), partialKaKeys,
                kaKeysOverride = listOf(PublicJwk.fromKey(partialKaKeys[0].public)),
            ),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(partialKaRes.statusCode() == 400) { "partial KA attested_keys must be rejected" }

        // 4f. L-2: Extra unexpected header on proof JWT -> 400
        val extraHdrRes = postBatch(
            body = batchProofsPayload(
                "bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair()),
                extraHeader = "unexpected_hdr" to "boom",
            ),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(extraHdrRes.statusCode() == 400) { "extra proof JWT header must be rejected" }

        // 4g. Duplicate keys in batch -> 400 invalid_proof
        val dupKeyPair = generateP256KeyPair()
        val dupRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(dupKeyPair, dupKeyPair)),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(dupRes.statusCode() == 400) { "expected 400 for duplicate keys, got ${dupRes.statusCode()}" }
        check(JSON.readTree(dupRes.body())["error"].asString() == "invalid_proof")

        // 4h. Batch size 0 -> 400 invalid_credential_request
        val emptyRes = postBatch(
            body = JSON.writeValueAsBytes(
                JSON.createObjectNode()
                    .put("credential_configuration_id", "bgow_pid_mdoc")
                    .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode())),
            ),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(emptyRes.statusCode() == 400) { "expected 400 for batch size 0, got ${emptyRes.statusCode()}" }
        check(JSON.readTree(emptyRes.body())["error"].asString() == "invalid_credential_request")

        // 4i. Batch size 31 -> 400 invalid_credential_request
        val overRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), List(31) { generateP256KeyPair() }),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(overRes.statusCode() == 400) { "expected 400 for batch size 31, got ${overRes.statusCode()}" }
        check(JSON.readTree(overRes.body())["error"].asString() == "invalid_credential_request")

        // 4j. Invalid runId -> 400 invalid_credential_request
        val wrongRunId = B64.encodeToString(ByteArray(16) { 0x42 })
        val wrongRunRes = postBatch(
            targetRunId = wrongRunId,
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair())),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(wrongRunRes.statusCode() == 400) { "expected 400 for wrong runId, got ${wrongRunRes.statusCode()}" }

        // 4k. Replayed nonce -> 400 invalid_proof
        val replayRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", mdocNonce, listOf(generateP256KeyPair())),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(replayRes.statusCode() == 400) { "expected 400 for replayed nonce, got ${replayRes.statusCode()}" }
        check(JSON.readTree(replayRes.body())["error"].asString() == "invalid_proof")

        // 4l. H-4 + L-2: Invalid access token -> 401 invalid_token (checked BEFORE proof parsing!)
        val badTokenRes = postBatch(
            body = JSON.writeValueAsBytes(
                JSON.createObjectNode()
                    .put("credential_configuration_id", "bgow_pid_mdoc")
                    .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add("not-even-a-jwt"))),
            ),
            token = "invalid-token-value",
            wiaHeader = freshWia,
        )
        check(badTokenRes.statusCode() == 401) { "expected 401 for bad access token, got ${badTokenRes.statusCode()}" }
        check(JSON.readTree(badTokenRes.body())["error"].asString() == "invalid_token")

        // 4m. L-2: Missing DPoP header -> 401 invalid_dpop_proof
        val noDpopRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair())),
            headers = mapOf(
                "Content-Type" to "application/json",
                "Accept" to "application/json",
                "Authorization" to "DPoP $freshToken",
                "OAuth-Client-Attestation" to freshWia,
            ),
        )
        check(noDpopRes.statusCode() == 401) { "expected 401 for missing DPoP, got ${noDpopRes.statusCode()}" }
        check(JSON.readTree(noDpopRes.body())["error"].asString() == "invalid_dpop_proof")

        // 4n. Missing OAuth-Client-Attestation header -> 400 invalid_proof
        val noWiaRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair())),
            token = freshToken,
            wiaHeader = null,
        )
        check(noWiaRes.statusCode() == 400) { "expected 400 for missing WIA, got ${noWiaRes.statusCode()}" }
        check(JSON.readTree(noWiaRes.body())["error"].asString() == "invalid_proof")

        // 4o. H-3: SUSPENDED PID pair must block batch issuance
        val suspendedTx = store.findByAccessToken(freshToken)!!
        suspendedTx.state = PairState.ACTIVE
        suspendedTx.pairStatus = PairStatus.SUSPENDED
        store.save(suspendedTx)
        val suspendedRes = postBatch(
            body = batchProofsPayload("bgow_pid_mdoc", fetchNonce(), listOf(generateP256KeyPair())),
            token = freshToken,
            wiaHeader = freshWia,
        )
        check(suspendedRes.statusCode() == 400) { "expected 400 for SUSPENDED PID pair, got ${suspendedRes.statusCode()}" }

        // 4p. HIGH-3: TOCTOU — transaction rejected between outer check and synchronized commit MUST NOT issue a batch!
        var onKaStatusCheck: (() -> Unit)? = null
        val toctouStore = PidStateStore(MemoryPidPersistence())
        val toctouService = PidIssuanceService(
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
            store = toctouStore,
            attestationProfile = profile,
            poaGrantKey = generateP256KeyPair(),
            poaTokenKey = generateP256KeyPair(),
            walletCleanup = WalletCleanup { error("unexpected cleanup") },
            consentAuthority = PoaConsentAuthority { decision, _ -> sha256Hex(decision.toByteArray(StandardCharsets.UTF_8)) },
            unitInvalidationAuthority = UnitInvalidationAuthority { _, _ -> error("unexpected invalidation") },
            attestationSignerTrust = attestationTrust,
            attestationStatusResolver = AttestationStatusResolver { role, ref, rId, at ->
                if (role == AttestationSignerRole.KA) onKaStatusCheck?.invoke()
                statusResolver.requireValid(role, ref, rId, at)
            },
            plannedTeardown = teardown,
            publicOrigin = pidOrigin,
        )
        val toctouTx = Transaction(
            runId = runId,
            issuanceId = toctouService.newTransactionId(),
            wia = wia,
            wiaDigest = sha256Hex(wia.toByteArray(StandardCharsets.US_ASCII)),
            wiaJkt = wiaJwk.thumbprint(),
            dpopJkt = ordinaryDpopJkt,
            poaDpopJkt = poaDpopJkt,
            clientId = CanonicalPidProfile.clientId,
            redirectUri = "https://wallet.bg-open-wallet.test/callback",
            stateValue = "toctou-state",
            codeChallenge = "toctou-challenge",
            requestUri = "urn:ietf:params:oauth:request_uri:toctou",
            predecessor = null,
            state = PairState.ACTIVE,
            record = syntheticCanonicalRecord("toctou-rec", now.minusSeconds(30), now.minusSeconds(30), now.plusSeconds(20L * 86400)),
            accessToken = "toctou-access-token",
            accessTokenExpiresAt = now.plusSeconds(600),
            pairStatus = PairStatus.VALID,
        )
        toctouStore.create(toctouTx)
        val toctouNonce = toctouService.nonce(runId, "127.0.0.1").nonce
        val toctouHolder = generateP256KeyPair()
        val toctouBody = JSON.readTree(batchProofsPayload("bgow_pid_mdoc", toctouNonce, listOf(toctouHolder)))
        val toctouProofs = (0 until toctouBody["proofs"]["jwt"].size()).map { toctouBody["proofs"]["jwt"][it].asString() }
        // Simulate concurrent rejection happening while verifyBatchCredentialProofs runs (before synchronized commit)
        onKaStatusCheck = {
            val current = toctouStore.findByAccessToken("toctou-access-token")!!
            current.state = PairState.REJECTED
            toctouStore.save(current)
        }
        val toctouFailure = try {
            toctouService.issueBatchCredential(
                BatchCredentialCommand(
                    runId = runId,
                    endpoint = toctouService.batchCredentialEndpoint(runId),
                    accessToken = "toctou-access-token",
                    dpop = dpop(toctouService.batchCredentialEndpoint(runId), "toctou-access-token"),
                    clientAttestation = wia,
                    configuration = PidConfiguration.MDOC,
                    proofs = toctouProofs,
                ),
            )
            error("expected ProtocolFailure(CONFLICT) when transaction transitions to REJECTED before commit")
        } catch (ex: ProtocolFailure) {
            ex
        }
        check(toctouFailure.reason == FailureReason.CONFLICT) { "expected CONFLICT for TOCTOU REJECTED, got ${toctouFailure.reason}" }
        check(toctouStore.findByAccessToken("toctou-access-token")!!.batchIssuedFormats.isEmpty())
    } finally {
        client.close()
        context.close()
    }
}
