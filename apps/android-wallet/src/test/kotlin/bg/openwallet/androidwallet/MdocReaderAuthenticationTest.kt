package bg.openwallet.androidwallet

import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private fun mraP256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun mraTag24(bstr: ByteArray): ByteArray = byteArrayOf(0xd8.toByte(), 0x18) + bstr

private fun mraHmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(key, "HmacSHA256"))
    doFinal(data)
}

private fun mraFixed32(value: java.math.BigInteger): ByteArray {
    val raw = value.toByteArray()
    val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
    return ByteArray(32 - unsigned.size) + unsigned
}

private fun mraRefusal(expected: MdocRefusalReason, block: () -> Unit) {
    val reason = try {
        block()
        null
    } catch (refused: MdocRequestRefused) {
        refused.reason
    }
    check(reason == expected) { "expected $expected but was $reason" }
}

/** Reader-side fixture: ephemeral session key, the exact transcript and a ReaderAuth key + chain. */
private class MraReader(engagement: WalletOwnedMdocEngagement, extraKeyLabels: Boolean = false) {
    val sessionKey = mraP256()
    val readerKeyBytes: ByteArray
    val transcript: ByteArray
    val authKey = mraP256()
    private val caKey = mraP256()
    val rootCert: java.security.cert.X509Certificate
    val leafCert: java.security.cert.X509Certificate
    val policy: ProximityReaderAccessPolicy
    private val skReader: ByteArray

    init {
        val now = java.time.Instant.now()
        val caName = DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8("rp-access-ca-v1"))))
        val alg = DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID))
        fun ext(oid: String, critical: Boolean, body: ByteArray) =
            if (critical) DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.boolean(true), DerEncoding.octetString(body))
            else DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.octetString(body))
        fun signCert(subject: ByteArray, pub: java.security.PublicKey, serial: Long, exts: List<ByteArray>): java.security.cert.X509Certificate {
            val tbs = DerEncoding.sequence(
                DerEncoding.context(0, DerEncoding.integer(java.math.BigInteger.valueOf(2))),
                DerEncoding.integer(java.math.BigInteger.valueOf(serial)),
                alg,
                caName,
                DerEncoding.sequence(DerEncoding.utcTime(now.minusSeconds(3_600)), DerEncoding.utcTime(now.plusSeconds(86_400))),
                subject,
                pub.encoded,
                DerEncoding.context(3, DerEncoding.sequence(*exts.toTypedArray())),
            )
            val sig = Signature.getInstance("SHA256withECDSA").run { initSign(caKey.private); update(tbs); sign() }
            return X509Certificates.parse(DerEncoding.sequence(tbs, alg, DerEncoding.bitString(sig)))
        }
        rootCert = signCert(
            caName, caKey.public, 1L,
            listOf(
                ext("2.5.29.19", true, DerEncoding.sequence(DerEncoding.boolean(true))),
                ext("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x06), 1)),
            ),
        )
        leafCert = signCert(
            DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8("Person Identity")))),
            authKey.public, 2L,
            listOf(
                ext("2.5.29.19", true, DerEncoding.sequence()),
                ext("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7)),
                ext("2.5.29.37", false, DerEncoding.sequence(DerEncoding.oid(X509Certificates.READER_AUTH_EKU_OID))),
            ),
        )
        val runId = "AAAAAAAAAAAAAAAAAAAAAA"
        val dp = ProximityReaderAccessPolicy.expectedCrlDistributionPoint(runId)
        val idpBody = DerEncoding.sequence(
            DerEncoding.context(0, DerEncoding.context(0, DerEncoding.value(0x86, dp.toByteArray(Charsets.US_ASCII)))),
        )
        val crlTbs = DerEncoding.sequence(
            DerEncoding.integer(java.math.BigInteger.ONE),
            alg,
            caName,
            DerEncoding.utcTime(now.minusSeconds(60)),
            DerEncoding.utcTime(now.plusSeconds(3_600)),
            DerEncoding.context(
                0,
                DerEncoding.sequence(
                    ext("2.5.29.20", false, DerEncoding.integer(java.math.BigInteger.ONE)),
                    ext("2.5.29.28", true, idpBody),
                ),
            ),
        )
        val crlSig = Signature.getInstance("SHA256withECDSA").run { initSign(caKey.private); update(crlTbs); sign() }
        val crlDer = DerEncoding.sequence(crlTbs, alg, DerEncoding.bitString(crlSig))
        val projKey = mraP256()
        val issuedAt = now.minusSeconds(60).truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val expiresAt = issuedAt.plusSeconds(86_400)
        val leafDerHash = Encoding.lowercaseHex(Encoding.sha256(leafCert.encoded))
        val leafSpkiHash = Encoding.lowercaseHex(Encoding.sha256(leafCert.publicKey.encoded))
        val crlHash = Encoding.lowercaseHex(Encoding.sha256(crlDer))
        val allowedAttrsHash = Encoding.lowercaseHex(
            Encoding.sha256("""{"allowed_attributes":["age_over_18"],"domain":"BGOW_RP_ALLOWED_ATTRIBUTES_V1"}""".toByteArray()),
        )
        val certNb = leafCert.notBefore.toInstant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val certNa = leafCert.notAfter.toInstant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val accessRef = """{"binding":{"allowed_attributes_sha256":"$allowedAttrsHash","intended_use":"proximity_age_verification","policy_version":"v1","rp_id":"rp-mra-test","service_id":"svc-mra","service_instance_id":"inst-mra-1"},"crl_distribution_point":"$dp","crl_next_update":"$expiresAt","crl_sha256":"$crlHash","crl_this_update":"$issuedAt","issuer_key_id":"rp-access-ca","leaf_der_sha256":"$leafDerHash","leaf_spki_sha256":"$leafSpkiHash","not_after":"$certNa","not_before":"$certNb","status":"VALID"}"""
        val record = """{"access_certificate_reference":$accessRef,"allowed_attributes":["age_over_18"],"channel":"PROXIMITY_ISO_18013_5","intended_use":"proximity_age_verification","policy_version":"v1","rp_id":"rp-mra-test","service_id":"svc-mra","service_instance_id":"inst-mra-1","status":"REGISTERED","use_case_id":"RP-SYN-AGE-CHECK"}"""
        val payloadObj = """{"records":[$record],"registration_certificate":"DISABLED","registry_profile":"synthetic-rp-registry-v1"}"""
        val payloadDigest = Encoding.lowercaseHex(Encoding.sha256(payloadObj.toByteArray()))
        val envelope = """{"expires_at":"$expiresAt","issued_at":"$issuedAt","payload":$payloadObj,"payload_digest":"$payloadDigest","previous_digest":"${"0".repeat(64)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":0}"""
        val kid = ProximityReaderAccessPolicy.projectionKeyVersion(projKey.public)
        val header = """{"alg":"ES256","kid":"$kid","typ":"${ProximityReaderAccessPolicy.RP_PROJECTION_TYP}"}"""
        val b64 = java.util.Base64.getUrlEncoder().withoutPadding()
        val signingInput = "${b64.encodeToString(header.toByteArray())}.${b64.encodeToString(envelope.toByteArray())}"
        val rawDerSig = Signature.getInstance("SHA256withECDSA").run {
            initSign(projKey.private)
            update(signingInput.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val projSig = EcdsaP1363.derToP1363(rawDerSig, normalizeLowS = true)
        val rpJws = "$signingInput.${b64.encodeToString(projSig)}"
        policy = ProximityReaderAccessPolicy(
            accessCertificateCrlDer = crlDer,
            rpRegistryProjectionJws = rpJws,
            trustedProjectionSigners = listOf(projKey.public),
            expectedRunId = runId,
            expectedGenesisDigest = Encoding.lowercaseHex(Encoding.sha256(rpJws.toByteArray(Charsets.US_ASCII))),
            expectedRpId = "rp-mra-test",
            expectedServiceId = "svc-mra",
            expectedServiceInstanceId = "inst-mra-1",
            expectedIntendedUse = "proximity_age_verification",
        )
        val pub = sessionKey.public as ECPublicKey
        val entries = mutableListOf(CborEncoding.integer(1L) to CborEncoding.integer(2L))
        if (extraKeyLabels) {
            entries += CborEncoding.integer(2L) to CborEncoding.bytes("reader-kid".toByteArray())
            entries += CborEncoding.integer(3L) to CborEncoding.integer(-25L)
        }
        entries += CborEncoding.integer(-1L) to CborEncoding.integer(1L)
        entries += CborEncoding.integer(-2L) to CborEncoding.bytes(mraFixed32(pub.w.affineX))
        entries += CborEncoding.integer(-3L) to CborEncoding.bytes(mraFixed32(pub.w.affineY))
        readerKeyBytes = mraTag24(CborEncoding.bytes(CborEncoding.map(*entries.toTypedArray())))
        transcript = CborEncoding.array(
            mraTag24(CborEncoding.bytes(engagement.encodedDeviceEngagement)),
            readerKeyBytes,
            CborEncoding.nullValue(),
        )
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(sessionKey.private)
            doPhase(engagement.walletSessionPublicKey, true)
            generateSecret()
        }
        val salt = MessageDigest.getInstance("SHA-256").digest(mraTag24(CborEncoding.bytes(transcript)))
        skReader = mraHmac(mraHmac(salt, shared), "SKReader\u0001".toByteArray(Charsets.US_ASCII))
    }

    fun signDer(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(authKey.private)
        update(message)
        sign()
    }

    fun items(intentToRetain: Boolean = false): ByteArray = MdocReaderRequestBuilder.itemsRequestBytes(
        DisclosureMinimizer.AGE_DOCUMENT_TYPE,
        mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
        intentToRetain,
    )

    fun signed(items: ByteArray = items()): ByteArray =
        MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, listOf(leafCert.encoded), ::signDer)

    fun establishment(deviceRequest: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
        val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), GCMParameterSpec(128, nonce))
            doFinal(deviceRequest)
        }
        return CborEncoding.map(
            CborEncoding.text("eReaderKey") to readerKeyBytes,
            CborEncoding.text("data") to CborEncoding.bytes(encrypted),
        )
    }
}

private fun mraIssuerSigned(docType: String, marker: String): ByteArray {
    val items = listOf(DisclosureMinimizer.AGE_ATTRIBUTE to byteArrayOf(0xf5.toByte()), "resident_marker" to CborEncoding.text(marker))
        .mapIndexed { index, (name, value) ->
            mraTag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer(index.toLong()),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(16) { index.toByte() }),
                        CborEncoding.text("elementIdentifier") to CborEncoding.text(name),
                        CborEncoding.text("elementValue") to value,
                    ),
                ),
            )
        }
    val mso = CborEncoding.map(
        CborEncoding.text("version") to CborEncoding.text("1.0"),
        CborEncoding.text("docType") to CborEncoding.text(docType),
    )
    return CborEncoding.map(
        CborEncoding.text("nameSpaces") to CborEncoding.map(
            CborEncoding.text(DisclosureMinimizer.AGE_DOCUMENT_TYPE) to CborEncoding.array(*items.toTypedArray()),
        ),
        CborEncoding.text("issuerAuth") to CborEncoding.array(
            CborEncoding.bytes(CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))),
            CborEncoding.map(),
            CborEncoding.bytes(mraTag24(CborEncoding.bytes(mso))),
            CborEncoding.bytes(ByteArray(64) { 9 }),
        ),
    )
}

internal val mdocReaderAuthenticationRegressions = listOf(
    Regression("reader x5chain rejects a singleton array and surplus certificate bytes", 13) {
        val key = mraP256()
        val chain = X509Certificates.issue(key.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
        val der = chain.leafDer
        check(MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.bytes(der)).single().encoded.contentEquals(der))
        check(runCatching {
            MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.array(CborEncoding.bytes(der)))
        }.isFailure)
        check(runCatching { MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.bytes(der + byteArrayOf(0))) }.isFailure)
    },
    Regression("Round-2 A-L1 reader identity comes from DER RDNs, not the RFC 2253 string", 13) {
        fun tlv(tag: Int, body: ByteArray) = byteArrayOf(tag.toByte(), body.size.toByte()) + body
        fun atv(oid: ByteArray, tag: Int, value: ByteArray) = tlv(0x31, tlv(0x30, tlv(0x06, oid) + tlv(tag, value)))
        val cn = byteArrayOf(0x55, 0x04, 0x03)
        val o = byteArrayOf(0x55, 0x04, 0x0a)
        // A CN containing ",O=" must stay one value; UTF-8, PrintableString and BMPString decode.
        val name = tlv(
            0x30,
            atv(o, 0x13, "Org".toByteArray()) +
                atv(cn, 0x0c, "Reader, O=Spoof".toByteArray(Charsets.UTF_8)) +
                atv(cn, 0x1e, "Кафе".toByteArray(Charsets.UTF_16BE)),
        )
        val parsed = X500NameAttributes.parse(name)
        check(parsed == listOf("2.5.4.10" to "Org", "2.5.4.3" to "Reader, O=Spoof", "2.5.4.3" to "Кафе")) { parsed.toString() }
        for (bad in listOf(
            name + byteArrayOf(0),
            tlv(0x30, atv(cn, 0x0c, "a\u0000b".toByteArray())),
            tlv(0x30, atv(byteArrayOf(0x55, 0x84.toByte()), 0x0c, "x".toByteArray())),
            byteArrayOf(0x30, 0x05, 0x31),
        )) {
            check(runCatching { X500NameAttributes.parse(bad) }.isFailure) { "malformed Name must be refused" }
        }
    },
    Regression("Round-1 L1 SessionTranscript keeps the exact received EReaderKeyBytes with extra kid/alg labels", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement, extraKeyLabels = true)
        engagement.openIncomingSessionEstablishment(reader.establishment(reader.signed())).use { opened ->
            check(opened.session.sessionTranscript.contentEquals(reader.transcript)) { "transcript must embed raw EReaderKeyBytes" }
            val request = MdocDeviceRequestVerifier.parse(
                opened.deviceRequest,
                opened.session.sessionTranscript,
                listOf(reader.rootCert),
                readerAccessPolicy = reader.policy,
            )
            check(request.readerAuthVerified && !request.readerIdentity.isNullOrBlank())
        }
        // Duplicate COSE_Key labels are refused.
        val duplicate = WalletOwnedMdocEngagement.start()
        val dupKey = mraTag24(
            CborEncoding.bytes(
                CborEncoding.map(
                    CborEncoding.integer(1L) to CborEncoding.integer(2L),
                    CborEncoding.integer(1L) to CborEncoding.integer(2L),
                    CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                    CborEncoding.integer(-2L) to CborEncoding.bytes(ByteArray(32) { 1 }),
                    CborEncoding.integer(-3L) to CborEncoding.bytes(ByteArray(32) { 2 }),
                ),
            ),
        )
        val rejected = runCatching {
            duplicate.openIncomingSessionEstablishment(
                CborEncoding.map(
                    CborEncoding.text("eReaderKey") to dupKey,
                    CborEncoding.text("data") to CborEncoding.bytes(ByteArray(32) { 3 }),
                ),
            ).close()
        }.isFailure
        check(rejected) { "duplicate COSE_Key labels must be rejected" }
    },
    Regression("Round-1 H1/H2 strict DeviceRequest parser enforces ReaderAuth, one DocRequest and no retention", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement)
        val roots = listOf(reader.rootCert)
        val parsed = MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, roots, readerAccessPolicy = reader.policy)
        MdocDeviceRequestVerifier.requireAgeProfile(parsed)
        check(parsed.readerAuthVerified && parsed.docType == DisclosureMinimizer.AGE_DOCUMENT_TYPE)

        val unsigned = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(
                CborEncoding.map(CborEncoding.text("itemsRequest") to reader.items()),
            ),
        )
        mraRefusal(MdocRefusalReason.READER_AUTH_ABSENT) {
            MdocDeviceRequestVerifier.parse(unsigned, reader.transcript, roots, readerAccessPolicy = reader.policy)
        }
        mraRefusal(MdocRefusalReason.READER_TRUST_UNCONFIGURED) {
            MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, emptyList(), readerAccessPolicy = reader.policy)
        }
        val foreign = MraReader(engagement)
        mraRefusal(MdocRefusalReason.READER_AUTH_INVALID) {
            MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, listOf(foreign.rootCert), readerAccessPolicy = reader.policy)
        }
        mraRefusal(MdocRefusalReason.READER_AUTH_INVALID) {
            MdocDeviceRequestVerifier.parse(reader.signed(), foreign.transcript, roots, readerAccessPolicy = reader.policy)
        }
        mraRefusal(MdocRefusalReason.INTENT_TO_RETAIN) {
            MdocDeviceRequestVerifier.parse(reader.signed(reader.items(intentToRetain = true)), reader.transcript, roots, readerAccessPolicy = reader.policy)
        }
        val oneDocRequest = MdocStrictCbor(reader.signed()).readStringMap()["docRequests"]!!
        val docRequestBytes = MdocStrictCbor(oneDocRequest).readEncodedArray().single()
        val twoDocRequests = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(docRequestBytes, docRequestBytes),
        )
        mraRefusal(MdocRefusalReason.MULTIPLE_DOC_REQUESTS) {
            MdocDeviceRequestVerifier.inspect(twoDocRequests, reader.transcript, roots, readerAccessPolicy = reader.policy)
        }
        val unknownKey = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(docRequestBytes),
            CborEncoding.text("extra") to CborEncoding.integer(1L),
        )
        mraRefusal(MdocRefusalReason.MALFORMED) { MdocDeviceRequestVerifier.inspect(unknownKey, reader.transcript, roots, readerAccessPolicy = reader.policy) }
        val indefinite = byteArrayOf(0xbf.toByte(), 0xff.toByte())
        mraRefusal(MdocRefusalReason.MALFORMED) { MdocDeviceRequestVerifier.inspect(indefinite, reader.transcript, roots, readerAccessPolicy = reader.policy) }
    },
    Regression("Round-1 H2 DeviceResponse uses the MSO docType and releases only requested consented items", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement)
        val request = MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, listOf(reader.rootCert), readerAccessPolicy = reader.policy)
        val device = mraP256()
        val sign: (ByteArray) -> ByteArray? = { message ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(device.private)
                update(message)
                sign()
            }
        }
        val response = MdocDeviceResponseBuilder.build(
            request,
            mraIssuerSigned(DisclosureMinimizer.AGE_DOCUMENT_TYPE, "never-released-marker"),
            reader.transcript,
            signDer = sign,
        )
        val text = String(response, Charsets.ISO_8859_1)
        check(text.contains(DisclosureMinimizer.AGE_ATTRIBUTE) && !text.contains("never-released-marker"))
        mraRefusal(MdocRefusalReason.DOCTYPE_MISMATCH) {
            MdocDeviceResponseBuilder.build(request, mraIssuerSigned("org.iso.18013.5.1.mDL", "m"), reader.transcript, signDer = sign)
        }
        mraRefusal(MdocRefusalReason.SIGNING_FAILED) {
            MdocDeviceResponseBuilder.build(request, mraIssuerSigned(DisclosureMinimizer.AGE_DOCUMENT_TYPE, "m"), reader.transcript) { null }
        }
        mraRefusal(MdocRefusalReason.CREDENTIAL_UNAVAILABLE) {
            MdocDeviceResponseBuilder.requireSatisfiable(request, byteArrayOf(0xa0.toByte()))
        }
    },
)
