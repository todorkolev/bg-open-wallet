package bg.openwallet.androidwallet.testing

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.InMemoryReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.RpProjectionCheckpointStore
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64

/** Test-only DER/X.509 helpers (public APIs only, so every test source set can share them). */
object TestX509 {
    const val DS_EKU = "1.0.18013.5.1.2"
    const val READER_EKU = "1.0.18013.5.1.6"

    fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    fun tlv(tag: Int, body: ByteArray): ByteArray {
        val n = body.size
        val len = when {
            n < 0x80 -> byteArrayOf(n.toByte())
            n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
            else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
        }
        return byteArrayOf(tag.toByte()) + len + body
    }

    fun seq(vararg items: ByteArray) = tlv(0x30, items.fold(ByteArray(0), ByteArray::plus))
    fun set(vararg items: ByteArray) = tlv(0x31, items.fold(ByteArray(0), ByteArray::plus))
    fun int(v: BigInteger) = tlv(0x02, v.toByteArray())
    fun bool(v: Boolean) = tlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0))
    fun octet(v: ByteArray) = tlv(0x04, v)
    fun bits(v: ByteArray, unused: Int = 0) = tlv(0x03, byteArrayOf(unused.toByte()) + v)
    fun utf8(s: String) = tlv(0x0C, s.toByteArray(Charsets.UTF_8))
    fun utc(i: Instant) = tlv(
        0x17,
        DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(i).toByteArray(Charsets.US_ASCII),
    )

    fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map(String::toLong)
        val out = java.io.ByteArrayOutputStream()
        fun base128(value: Long) {
            val stack = ArrayList<Int>()
            var v = value
            do {
                stack += (v and 0x7f).toInt()
                v = v shr 7
            } while (v > 0)
            for (i in stack.indices.reversed()) out.write(if (i > 0) stack[i] or 0x80 else stack[i])
        }
        base128(arcs[0] * 40 + arcs[1])
        arcs.drop(2).forEach(::base128)
        return tlv(0x06, out.toByteArray())
    }

    fun name(cn: String, organization: String? = null): ByteArray {
        val rdns = buildList {
            organization?.let { add(set(seq(oid("2.5.4.10"), utf8(it)))) }
            add(set(seq(oid("2.5.4.3"), utf8(cn))))
        }
        return seq(*rdns.toTypedArray())
    }

    fun ext(oid: String, critical: Boolean, inner: ByteArray) =
        if (critical) seq(oid(oid), bool(true), octet(inner)) else seq(oid(oid), octet(inner))

    fun issue(
        subject: ByteArray,
        issuer: ByteArray,
        publicKey: PublicKey,
        signingKey: PrivateKey,
        serial: Long,
        notBefore: Instant,
        notAfter: Instant,
        ca: Boolean,
        pathLen: Int? = null,
        ekus: List<String>? = null,
        sanDnsNames: List<String> = emptyList(),
        sanUris: List<String> = emptyList(),
        extraExtensions: List<ByteArray> = emptyList(),
    ): X509Certificate {
        val extensions = buildList {
            add(ext("2.5.29.19", true, if (ca) seq(*listOfNotNull(bool(true), pathLen?.let { int(BigInteger.valueOf(it.toLong())) }).toTypedArray()) else seq()))
            add(ext("2.5.29.15", true, if (ca) bits(byteArrayOf(0x06), 1) else bits(byteArrayOf(0x80.toByte()), 7)))
            ekus?.let { add(ext("2.5.29.37", false, seq(*it.map(::oid).toTypedArray()))) }
            if (sanDnsNames.isNotEmpty() || sanUris.isNotEmpty()) {
                val generalNames = sanDnsNames.map { tlv(0x82, it.toByteArray(Charsets.US_ASCII)) } +
                    sanUris.map { tlv(0x86, it.toByteArray(Charsets.US_ASCII)) }
                add(ext("2.5.29.17", false, seq(*generalNames.toTypedArray())))
            }
            addAll(extraExtensions)
        }
        val algorithm = seq(oid("1.2.840.10045.4.3.2"))
        val tbs = seq(
            tlv(0xA0, int(BigInteger.valueOf(2))),
            int(BigInteger.valueOf(serial)),
            algorithm,
            issuer,
            seq(utc(notBefore), utc(notAfter)),
            subject,
            publicKey.encoded,
            tlv(0xA3, seq(*extensions.toTypedArray())),
        )
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(signingKey)
            update(tbs)
            sign()
        }
        return parse(seq(tbs, algorithm, bits(signature)))
    }

    fun parse(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate

    /** Splits DER [content] into its top-level TLVs as (tag, full TLV, value). */
    fun elements(content: ByteArray): List<Triple<Int, ByteArray, ByteArray>> {
        val out = ArrayList<Triple<Int, ByteArray, ByteArray>>()
        var pos = 0
        while (pos < content.size) {
            val start = pos
            val tag = content[pos++].toInt() and 0xff
            var len = content[pos++].toInt() and 0xff
            if (len and 0x80 != 0) {
                val n = len and 0x7f
                len = 0
                repeat(n) { len = (len shl 8) or (content[pos++].toInt() and 0xff) }
            }
            out += Triple(tag, content.copyOfRange(start, pos + len), content.copyOfRange(pos, pos + len))
            pos += len
        }
        return out
    }

    /** Verifies a PKCS#10 request's ES256 self-signature and returns its subject public key. */
    fun verifiedCsrPublicKey(csr: ByteArray): PublicKey {
        val (_, _, body) = elements(csr).single()
        val (info, algorithm, signature) = elements(body)
        require(algorithm.second.contentEquals(seq(oid("1.2.840.10045.4.3.2")))) { "CSR is not ES256" }
        val infoFields = elements(info.third)
        val spki = infoFields[2].second
        val key = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(spki))
        val sig = signature.third.copyOfRange(1, signature.third.size)
        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(info.second)
            verify(sig)
        }
        require(ok) { "CSR self-signature is invalid" }
        return key
    }

    fun fixed32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }

    const val DEFAULT_TEST_RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
    private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

    fun derToP1363(der: ByteArray, normalizeLowS: Boolean = true): ByteArray {
        var pos = 2
        if (der[1].toInt() and 0x80 != 0) pos += der[1].toInt() and 0x7f
        fun next(): BigInteger {
            require(der[pos].toInt() == 0x02)
            val len = der[pos + 1].toInt()
            val value = BigInteger(1, der.copyOfRange(pos + 2, pos + 2 + len))
            pos += 2 + len
            return value
        }
        val r = next()
        val rawS = next()
        val s = if (normalizeLowS && rawS > P256_HALF_ORDER) P256_ORDER.subtract(rawS) else rawS
        return fixed32(r) + fixed32(s)
    }

    fun toHighS(p1363: ByteArray): ByteArray {
        require(p1363.size == 64)
        val r = BigInteger(1, p1363.copyOfRange(0, 32))
        val s = BigInteger(1, p1363.copyOfRange(32, 64))
        val highS = if (s <= P256_HALF_ORDER) P256_ORDER.subtract(s) else s
        return fixed32(r) + fixed32(highS)
    }

    fun crl(
        issuerCert: X509Certificate,
        issuerKey: PrivateKey,
        thisUpdate: Instant,
        nextUpdate: Instant,
        crlNumber: Long = 1L,
        revokedSerials: List<BigInteger> = emptyList(),
        distributionPoint: String? = ProximityReaderAccessPolicy.expectedCrlDistributionPoint(DEFAULT_TEST_RUN_ID),
    ): ByteArray {
        val algorithm = seq(oid("1.2.840.10045.4.3.2"))
        val fields = mutableListOf(
            int(BigInteger.ONE),
            algorithm,
            issuerCert.subjectX500Principal.encoded,
            utc(thisUpdate),
            utc(nextUpdate),
        )
        if (revokedSerials.isNotEmpty()) {
            val entries = revokedSerials.map { serial -> seq(int(serial), utc(thisUpdate)) }
            fields += seq(*entries.toTypedArray())
        }
        val extensions = mutableListOf(
            ext("2.5.29.20", false, int(BigInteger.valueOf(crlNumber))),
        )
        if (distributionPoint != null) {
            val idpBody = seq(tlv(0xA0, tlv(0xA0, tlv(0x86, distributionPoint.toByteArray(Charsets.US_ASCII)))))
            extensions += ext("2.5.29.28", true, idpBody)
        }
        fields += tlv(0xA0, seq(*extensions.toTypedArray()))
        val tbs = seq(*fields.toTypedArray())
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(issuerKey)
            update(tbs)
            sign()
        }
        return seq(tbs, algorithm, bits(sig))
    }

    fun rpRegistryProjectionJws(
        leaf: X509Certificate,
        crlDer: ByteArray,
        now: Instant = Instant.now(),
        allowedAttributes: Set<String> = setOf("age_over_18"),
        rpId: String = "rp-syn-age-check",
        serviceId: String = "urn:bgow:synthetic:service:age-check",
        serviceInstanceId: String = "rp-syn-age-check-v1",
        intendedUse: String = "SYNTHETIC_AGE_OVER_18_CHECK",
        policyVersion: String = "rp-syn-age-check-policy-v1",
        registrationStatus: String = "REGISTERED",
        certificateStatus: String = "VALID",
        profileId: String = ProximityReaderAccessPolicy.DEFAULT_PROFILE_ID,
        runId: String = DEFAULT_TEST_RUN_ID,
        sequence: Long = 0L,
        previousDigest: String = "0".repeat(64),
        issuedAt: Instant = now.minusSeconds(300).truncatedTo(java.time.temporal.ChronoUnit.SECONDS),
        expiresAt: Instant = issuedAt.plusSeconds(86_400),
        crlDistributionPoint: String = ProximityReaderAccessPolicy.expectedCrlDistributionPoint(runId),
        projectionKey: KeyPair = p256(),
    ): Pair<String, PublicKey> {
        fun sha256Hex(bytes: ByteArray) =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val leafDerHash = sha256Hex(leaf.encoded)
        val leafSpkiHash = sha256Hex(leaf.publicKey.encoded)
        val crlHash = sha256Hex(crlDer)
        val sortedAttrs = allowedAttributes.sorted()
        val attrsJson = sortedAttrs.joinToString(",") { "\"$it\"" }
        val allowedAttrsInput = """{"allowed_attributes":[$attrsJson],"domain":"BGOW_RP_ALLOWED_ATTRIBUTES_V1"}"""
        val allowedAttrsSha = sha256Hex(allowedAttrsInput.toByteArray(Charsets.UTF_8))
        val certNotBefore = leaf.notBefore.toInstant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val certNotAfter = leaf.notAfter.toInstant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val crlThisUpdate = issuedAt
        val crlNextUpdate = expiresAt
        val accessRef = """{"binding":{"allowed_attributes_sha256":"$allowedAttrsSha","intended_use":"$intendedUse","policy_version":"$policyVersion","rp_id":"$rpId","service_id":"$serviceId","service_instance_id":"$serviceInstanceId"},"crl_distribution_point":"$crlDistributionPoint","crl_next_update":"$crlNextUpdate","crl_sha256":"$crlHash","crl_this_update":"$crlThisUpdate","issuer_key_id":"rp-access-ca","leaf_der_sha256":"$leafDerHash","leaf_spki_sha256":"$leafSpkiHash","not_after":"$certNotAfter","not_before":"$certNotBefore","status":"$certificateStatus"}"""
        val record = """{"access_certificate_reference":$accessRef,"allowed_attributes":[$attrsJson],"channel":"PROXIMITY_ISO_18013_5","intended_use":"$intendedUse","policy_version":"$policyVersion","rp_id":"$rpId","service_id":"$serviceId","service_instance_id":"$serviceInstanceId","status":"$registrationStatus","use_case_id":"RP-SYN-AGE-CHECK"}"""
        val payloadObj = """{"records":[$record],"registration_certificate":"DISABLED","registry_profile":"synthetic-rp-registry-v1"}"""
        val payloadDigest = sha256Hex(payloadObj.toByteArray(Charsets.UTF_8))
        val envelope = """{"expires_at":"$expiresAt","issued_at":"$issuedAt","payload":$payloadObj,"payload_digest":"$payloadDigest","previous_digest":"$previousDigest","profile_id":"$profileId","run_id":"$runId","sequence":$sequence}"""
        val kid = ProximityReaderAccessPolicy.projectionKeyVersion(projectionKey.public)
        val header = """{"alg":"ES256","kid":"$kid","typ":"${ProximityReaderAccessPolicy.RP_PROJECTION_TYP}"}"""
        val signingInput = "${b64.encodeToString(header.toByteArray(Charsets.UTF_8))}.${b64.encodeToString(envelope.toByteArray(Charsets.UTF_8))}"
        val sig = derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(projectionKey.private)
                update(signingInput.toByteArray(Charsets.US_ASCII))
                sign()
            },
            normalizeLowS = true,
        )
        return "$signingInput.${b64.encodeToString(sig)}" to projectionKey.public
    }

    fun readerAccessPolicy(
        leaf: X509Certificate,
        crlDer: ByteArray,
        now: Instant = Instant.now(),
        allowedAttributes: Set<String> = setOf("age_over_18"),
        rpId: String = "rp-syn-age-check",
        serviceId: String = "urn:bgow:synthetic:service:age-check",
        serviceInstanceId: String = "rp-syn-age-check-v1",
        intendedUse: String = "SYNTHETIC_AGE_OVER_18_CHECK",
        policyVersion: String = "rp-syn-age-check-policy-v1",
        registrationStatus: String = "REGISTERED",
        certificateStatus: String = "VALID",
        profileId: String = ProximityReaderAccessPolicy.DEFAULT_PROFILE_ID,
        runId: String = DEFAULT_TEST_RUN_ID,
        sequence: Long = 0L,
        previousDigest: String = "0".repeat(64),
        validFrom: Instant = now.minusSeconds(300).truncatedTo(java.time.temporal.ChronoUnit.SECONDS),
        validUntil: Instant = validFrom.plusSeconds(86_400),
        projectionKey: KeyPair = p256(),
        crlCheckpointStore: ReaderAccessCrlCheckpointStore = InMemoryReaderAccessCrlCheckpointStore(),
        projectionCheckpointStore: RpProjectionCheckpointStore? = null,
        expectedGenesisDigest: String? = null,
        rpRegistryProjectionChain: List<String> = emptyList(),
    ): ProximityReaderAccessPolicy {
        val (jws, pub) = rpRegistryProjectionJws(
            leaf = leaf,
            crlDer = crlDer,
            now = now,
            allowedAttributes = allowedAttributes,
            rpId = rpId,
            serviceId = serviceId,
            serviceInstanceId = serviceInstanceId,
            intendedUse = intendedUse,
            policyVersion = policyVersion,
            registrationStatus = registrationStatus,
            certificateStatus = certificateStatus,
            profileId = profileId,
            runId = runId,
            sequence = sequence,
            previousDigest = previousDigest,
            issuedAt = validFrom,
            expiresAt = validUntil,
            projectionKey = projectionKey,
        )
        val resolvedGenesis = expectedGenesisDigest ?: if (sequence == 0L) {
            MessageDigest.getInstance("SHA-256").digest(jws.toByteArray(Charsets.US_ASCII))
                .joinToString("") { "%02x".format(it) }
        } else {
            null
        }
        return ProximityReaderAccessPolicy(
            accessCertificateCrlDer = crlDer,
            rpRegistryProjectionJws = jws,
            trustedProjectionSigners = listOf(pub),
            expectedProfileId = profileId,
            expectedRunId = runId,
            expectedRpId = rpId,
            expectedServiceId = serviceId,
            expectedServiceInstanceId = serviceInstanceId,
            expectedIntendedUse = intendedUse,
            crlCheckpointStore = crlCheckpointStore,
            projectionCheckpointStore = projectionCheckpointStore,
            expectedGenesisDigest = resolvedGenesis,
            rpRegistryProjectionChain = rpRegistryProjectionChain,
        )
    }
}

/** A self-signed IACA root and one Document Signer (with the mdoc DS EKU unless disabled). */
class MdocTestPki private constructor(
    val iacaKey: KeyPair,
    val iaca: X509Certificate,
    val dsKey: KeyPair,
    val ds: X509Certificate,
    val intermediates: List<X509Certificate> = emptyList(),
) {
    companion object {
        fun create(
            now: Instant = Instant.now(),
            dsEku: Boolean = true,
            name: String = "Test IACA",
            sanDnsNames: List<String> = emptyList(),
            sanUris: List<String> = emptyList(),
            dsExtensions: List<ByteArray> = emptyList(),
        ): MdocTestPki {
            val iacaKey = TestX509.p256()
            val dsKey = TestX509.p256()
            val iacaName = TestX509.name(name)
            val iaca = TestX509.issue(iacaName, iacaName, iacaKey.public, iacaKey.private, 1, now.minusSeconds(86_400), now.plusSeconds(365L * 86_400), ca = true, pathLen = 0)
            val ds = TestX509.issue(
                TestX509.name("$name Document Signer"), iacaName, dsKey.public, iacaKey.private, 2,
                now.minusSeconds(3_600), now.plusSeconds(180L * 86_400), ca = false,
                ekus = if (dsEku) listOf(TestX509.DS_EKU) else null,
                sanDnsNames = sanDnsNames,
                sanUris = sanUris,
                extraExtensions = dsExtensions,
            )
            return MdocTestPki(iacaKey, iaca, dsKey, ds)
        }

        fun createWithIntermediate(
            now: Instant = Instant.now(),
            dsEku: Boolean = true,
            name: String = "Test IACA",
            sanDnsNames: List<String> = emptyList(),
            sanUris: List<String> = emptyList(),
            intermediateExtraExtensions: List<ByteArray> = emptyList(),
        ): MdocTestPki {
            val iacaKey = TestX509.p256()
            val interKey = TestX509.p256()
            val dsKey = TestX509.p256()
            val iacaName = TestX509.name(name)
            val interName = TestX509.name("$name Intermediate CA")
            val iaca = TestX509.issue(
                iacaName, iacaName, iacaKey.public, iacaKey.private, 1,
                now.minusSeconds(86_400), now.plusSeconds(365L * 86_400), ca = true, pathLen = 1,
            )
            val intermediate = TestX509.issue(
                interName, iacaName, interKey.public, iacaKey.private, 2,
                now.minusSeconds(43_200), now.plusSeconds(300L * 86_400), ca = true, pathLen = 0,
                extraExtensions = intermediateExtraExtensions,
            )
            val ds = TestX509.issue(
                TestX509.name("$name Document Signer"), interName, dsKey.public, interKey.private, 3,
                now.minusSeconds(3_600), now.plusSeconds(180L * 86_400), ca = false,
                ekus = if (dsEku) listOf(TestX509.DS_EKU) else null,
                sanDnsNames = sanDnsNames,
                sanUris = sanUris,
            )
            return MdocTestPki(iacaKey, iaca, dsKey, ds, listOf(intermediate))
        }
    }
}

/** Builds genuinely signed ISO/IEC 18013-5 `IssuerSigned` structures for tests. */
object MdocTestIssuer {
    fun tag24(bstr: ByteArray): ByteArray = byteArrayOf(0xD8.toByte(), 0x18) + bstr
    private fun tdate(instant: Instant): ByteArray = byteArrayOf(0xC0.toByte()) + CborEncoding.text(instant.toString())
    val TRUE: ByteArray = byteArrayOf(0xF5.toByte())
    val FALSE: ByteArray = byteArrayOf(0xF4.toByte())

    fun coseKey(pub: ECPublicKey): ByteArray = CborEncoding.map(
        CborEncoding.integer(1) to CborEncoding.integer(2),
        CborEncoding.integer(-1) to CborEncoding.integer(1),
        CborEncoding.integer(-2) to CborEncoding.bytes(TestX509.fixed32(pub.w.affineX)),
        CborEncoding.integer(-3) to CborEncoding.bytes(TestX509.fixed32(pub.w.affineY)),
    )

    fun pidElements(): List<Pair<String, ByteArray>> = listOf(
        "family_name" to CborEncoding.text("Petrova"),
        "given_name" to CborEncoding.text("Elena"),
        "birth_date" to (byteArrayOf(0xd9.toByte(), 0x03, 0xec.toByte()) + CborEncoding.text("2000-01-01")),
        "place_of_birth" to CborEncoding.map(CborEncoding.text("country") to CborEncoding.text("BG")),
        "nationality" to CborEncoding.array(CborEncoding.text("BG")),
        "issuing_authority" to CborEncoding.text("Synthetic issuer"),
        "issuing_country" to CborEncoding.text("BG"),
        "portrait" to CborEncoding.bytes(byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte())),
        "personal_administrative_number" to CborEncoding.text("SYN-1234"),
    ).sortedBy { it.first }

    fun issuerSigned(
        pki: MdocTestPki,
        docType: String,
        namespace: String,
        elements: List<Pair<String, ByteArray>>,
        deviceKey: ECPublicKey,
        validFrom: Instant,
        validUntil: Instant,
        status: Pair<Long, String>? = null,
        corruptDigestOf: String? = null,
        firstDigestId: Int = 0,
        omitLastItem: Boolean = false,
        appendIaca: Boolean = false,
        forbiddenMsoField: String? = null,
        saltBytes: Int = if (docType in setOf("eu.europa.ec.eudi.pid.1", "eu.europa.ec.av.1")) 32 else 16,
    ): ByteArray {
        val items = elements.mapIndexed { index, (name, value) ->
            tag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer((index + firstDigestId).toLong()),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(saltBytes) { (31 * index + it).toByte() }),
                        CborEncoding.text("elementIdentifier") to CborEncoding.text(name),
                        CborEncoding.text("elementValue") to value,
                    ),
                ),
            )
        }
        val digests = items.mapIndexed { index, item ->
            val digest = MessageDigest.getInstance("SHA-256").digest(item)
            if (elements[index].first == corruptDigestOf) digest[0] = (digest[0].toInt() xor 0x01).toByte()
            CborEncoding.integer((index + firstDigestId).toLong()) to CborEncoding.bytes(digest)
        }
        val msoEntries = mutableListOf(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("valueDigests") to CborEncoding.map(CborEncoding.text(namespace) to CborEncoding.map(*digests.toTypedArray())),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(*buildList {
                add(CborEncoding.text("deviceKey") to coseKey(deviceKey))
                if (forbiddenMsoField in setOf("keyInfo", "keyAuthorizations")) {
                    add(CborEncoding.text(requireNotNull(forbiddenMsoField)) to CborEncoding.map())
                }
            }.toTypedArray()),
            CborEncoding.text("docType") to CborEncoding.text(docType),
            CborEncoding.text("validityInfo") to CborEncoding.map(*buildList {
                add(CborEncoding.text("signed") to tdate(validFrom))
                add(CborEncoding.text("validFrom") to tdate(validFrom))
                add(CborEncoding.text("validUntil") to tdate(validUntil))
                if (forbiddenMsoField == "expectedUpdate") add(CborEncoding.text("expectedUpdate") to tdate(validUntil))
            }.toTypedArray()),
        )
        status?.let { (idx, uri) ->
            msoEntries += CborEncoding.text("status") to CborEncoding.map(
                CborEncoding.text("status_list") to CborEncoding.map(
                    CborEncoding.text("idx") to CborEncoding.integer(idx),
                    CborEncoding.text("uri") to CborEncoding.text(uri),
                ),
            )
        }
        val payload = tag24(CborEncoding.bytes(CborEncoding.map(*msoEntries.toTypedArray())))
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1) to CborEncoding.integer(-7))
        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(payload),
        )
        val signature = TestX509.derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(sigStructure)
                sign()
            },
        )
        val chain = listOf(pki.ds) + pki.intermediates + listOfNotNull(pki.iaca.takeIf { appendIaca })
        val x5chain = if (chain.size == 1) {
            CborEncoding.bytes(pki.ds.encoded)
        } else {
            CborEncoding.array(*chain.map { CborEncoding.bytes(it.encoded) }.toTypedArray())
        }
        val issuerAuth = CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(CborEncoding.integer(33) to x5chain),
            CborEncoding.bytes(payload),
            CborEncoding.bytes(signature),
        )
        return CborEncoding.map(
            CborEncoding.text("nameSpaces") to CborEncoding.map(CborEncoding.text(namespace) to CborEncoding.array(*(if (omitLastItem) items.dropLast(1) else items).toTypedArray())),
            CborEncoding.text("issuerAuth") to issuerAuth,
        )
    }
}

/** Builds signed ETSI LoTE compact JWS documents for tests. */
object TestLote {
    const val GRANTED = "http" + "://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
    const val WITHDRAWN = "http" + "://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn"
    const val EAA_PUB = "http" + "://uri.etsi.org/TrstSvc/Svctype/EAA/Pub"
    const val PID = "http" + "://uri.etsi.org/TrstSvc/Svctype/PID/Issuance"
    const val WRPAC = "http" + "://uri.etsi.org/TrstSvc/Svctype/WRPAC/Issuance"

    data class Entity(val id: String, val serviceType: String, val certificates: List<X509Certificate>, val status: String = GRANTED)

    class Operator(now: Instant = Instant.now()) {
        private val anchorKey = TestX509.p256()
        val signerKey = TestX509.p256()
        val anchor: X509Certificate = TestX509.name("Test LoTE Operator").let {
            TestX509.issue(it, it, anchorKey.public, anchorKey.private, 10, now.minusSeconds(86_400), now.plusSeconds(365L * 86_400), ca = true, pathLen = 0)
        }
        val signer: X509Certificate = TestX509.issue(
            TestX509.name("Test LoTE Signer"), TestX509.name("Test LoTE Operator"), signerKey.public, anchorKey.private, 11,
            now.minusSeconds(3_600), now.plusSeconds(90L * 86_400), ca = false,
        )

        fun sign(
            entities: List<Entity>,
            issuedAt: Instant,
            nextUpdate: Instant,
            sequence: Long,
            typ: String = "application/lote+jwt",
            signingKey: PrivateKey = signerKey.private,
        ): String {
            val b64 = Base64.getEncoder()
            val url = Base64.getUrlEncoder().withoutPadding()
            val header = """{"alg":"ES256","typ":"$typ","x5c":["${b64.encodeToString(signer.encoded)}"],"sigT":"$issuedAt"}"""
            val entityJson = entities.joinToString(",") { e ->
                val certs = e.certificates.joinToString(",") { "\"${b64.encodeToString(it.encoded)}\"" }
                """{"entity_id":"${e.id}","entity_name":"${e.id}","service_type":"${e.serviceType}","service_status":"${e.status}","status_starting_time":"${issuedAt.minusSeconds(60)}","certificates":[$certs]}"""
            }
            val payload = """{"list_and_scheme_information":{"list_type":"EUDI","scheme_territory":"BG","scheme_operator_name":"Test Operator","list_issue_date_time":"$issuedAt","next_update":"$nextUpdate","sequence_number":$sequence,"pointers_to_other_lotes":[]},"trusted_entities":[$entityJson]}"""
            val input = url.encodeToString(header.toByteArray()) + "." + url.encodeToString(payload.toByteArray())
            val signature = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(signingKey)
                    update(input.toByteArray(Charsets.US_ASCII))
                    sign()
                },
            )
            return input + "." + url.encodeToString(signature)
        }
    }
}
