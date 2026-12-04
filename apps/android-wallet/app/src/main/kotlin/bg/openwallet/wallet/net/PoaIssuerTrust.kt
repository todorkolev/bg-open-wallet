package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.json
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.math.BigInteger
import java.net.URI
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal interface PoaCrlStore {
    fun load(): ByteArray?
    fun save(crlDer: ByteArray)
}

internal class EncryptedPoaCrlStore(storageFactory: () -> EncryptedWalletStorage) : PoaCrlStore {
    constructor(storage: EncryptedWalletStorage) : this({ storage })

    private val storage by lazy(storageFactory)

    override fun load(): ByteArray? = storage.read()?.let { storage.open(it, AAD) }
    override fun save(crlDer: ByteArray) = storage.write(storage.seal(crlDer, AAD))

    private companion object {
        val AAD = "bg.openwallet.wallet.poa-document-crl.v1".toByteArray(Charsets.US_ASCII)
    }
}

internal fun interface PoaIssuerTrust {
    fun verify(issuerSigned: ByteArray, target: PublicKey, run: String, now: Instant): bg.openwallet.androidwallet.VerifiedIssuerSigned

    val plannedTeardown: Instant? get() = null

    fun crlEndpoint(run: String): URI? = null

    fun isCrlExpired(now: Instant): Boolean = false

    fun updateDocumentSignerCrl(crlDer: ByteArray, run: String, now: Instant) = Unit

    fun requireSeparateRoots(pidRoots: List<X509Certificate>) = Unit

    fun requireRetirementReceipt(
        receipt: String, run: String, generation: Long, references: List<*>, familyKey: ECPublicKey,
        statusOrigin: URI, now: Instant,
    ): Unit = throw LiveRefusal(LiveIssue.TRUST_REQUIRED)

    companion object {
        private val RETIREMENT_RECEIPT_CLAIMS = setOf(
            "iss", "aud", "iat", "exp", "jti", "domain", "profile_id", "run_id",
            "family_dpop_jkt", "successor_batch_association_id",
            "successor_generation_id", "predecessor_generation_id",
            "ordered_30_predecessor_status_references", "target_status",
        )

        fun fromRelease(
            roots: String,
            history: String,
            crl: String,
            trustOrigin: URI,
            statusSpki: String,
            plannedTeardown: Instant? = null,
            crlStore: PoaCrlStore? = null,
        ): PoaIssuerTrust? {
            val anchors = LiveCredentialWiring.issuerRoots(roots)
            val historyRows = PidSigningHistory.fromRelease(history) ?: return null
            // Finding #14: require authenticated plannedTeardown fail-closed so PoA admission limits cannot be disabled.
            val effectiveTeardown = plannedTeardown ?: historyRows.plannedTeardown ?: return null
            val releaseCrl = parseCrl(runCatching { Base64.getDecoder().decode(crl) }.getOrNull() ?: return null) ?: return null
            val releaseCrlNumber = extractCrlNumber(releaseCrl) ?: return null
            if (anchors.isEmpty()) return null
            val statusKey = LiveCredentialWiring.receiptKey(statusSpki)
            val normalizedTrust = trustOrigin.toASCIIString().trimEnd('/')
            val lock = Any()
            var currentCrl: X509CRL = releaseCrl
            var currentCrlNumber: BigInteger = releaseCrlNumber
            var currentCrlSha256: String = LivePidPairActivation.sha256Hex(releaseCrl.encoded)
            if (crlStore != null) {
                val storedDer = try {
                    crlStore.load()
                } catch (_: Exception) {
                    return null
                }
                if (storedDer != null) {
                    val stored = parseCrl(storedDer) ?: return null
                    val storedNum = extractCrlNumber(stored) ?: return null
                    if (storedNum > currentCrlNumber) {
                        currentCrl = stored
                        currentCrlNumber = storedNum
                        currentCrlSha256 = LivePidPairActivation.sha256Hex(stored.encoded)
                    } else if (storedNum == currentCrlNumber) {
                        val storedDigest = LivePidPairActivation.sha256Hex(stored.encoded)
                        if (storedDigest != currentCrlSha256) return null
                    }
                }
            }
            return object : PoaIssuerTrust {
                override val plannedTeardown: Instant? = effectiveTeardown

                override fun crlEndpoint(run: String): URI =
                    URI("$normalizedTrust/mdoc/${MdocIssuerSignedVerifier.AGE_DOC_TYPE}/crl/$run.crl")

                override fun isCrlExpired(now: Instant): Boolean = synchronized(lock) {
                    val until = currentCrl.nextUpdate?.toInstant() ?: return@synchronized true
                    !now.isBefore(until)
                }

                override fun updateDocumentSignerCrl(crlDer: ByteArray, run: String, now: Instant) {
                    synchronized(lock) {
                        val candidate = parseCrl(crlDer) ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                        val point = "$normalizedTrust/mdoc/${MdocIssuerSignedVerifier.AGE_DOC_TYPE}/crl/$run.crl"
                        val number = validateCrlEnvelope(candidate, anchors, point, run, now, requireNumber = true)
                            ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                        val digest = LivePidPairActivation.sha256Hex(candidate.encoded)
                        if (number < currentCrlNumber || (number == currentCrlNumber && digest != currentCrlSha256)) {
                            throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                        }
                        // Persist CRL checkpoint fail-closed BEFORE updating in-memory state.
                        try {
                            crlStore?.save(candidate.encoded)
                        } catch (_: Exception) {
                            throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                        }
                        currentCrl = candidate
                        currentCrlNumber = number
                        currentCrlSha256 = digest
                    }
                }

                override fun requireSeparateRoots(pidRoots: List<X509Certificate>) {
                    if (anchors.any { poa -> pidRoots.any { it.publicKey.encoded.contentEquals(poa.publicKey.encoded) } }) {
                        throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                    }
                }

                override fun verify(issuerSigned: ByteArray, target: PublicKey, run: String, now: Instant):
                    bg.openwallet.androidwallet.VerifiedIssuerSigned {
                    val admitted = MdocIssuerSignedVerifier.verify(
                        issuerSigned, anchors, target,
                        setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), now,
                    )
                    val leaf = admitted.issuerSigningCertificate
                    val row = historyRows.requireAuthorizedRow(run, PidSigningHistory.POA_MDOC, leaf, admitted.validFrom)
                    val expectedPoint = "$normalizedTrust/mdoc/${MdocIssuerSignedVerifier.AGE_DOC_TYPE}/crl/$run.crl"
                    val activeCrl = synchronized(lock) { currentCrl }
                    val matchedRoot = requireCrl(activeCrl, anchors, leaf, expectedPoint, run, now)
                    require(admitted.validFrom == row.signingNotBefore) {
                        "PoA MSO validFrom does not match shared document signer activation timestamp"
                    }
                    val expectedValidUntil = listOfNotNull(
                        admitted.validFrom.plusSeconds(30L * 86_400L),
                        leaf.notAfter.toInstant(),
                        matchedRoot.notAfter.toInstant(),
                        effectiveTeardown,
                    ).min()
                    require(admitted.validUntil == expectedValidUntil) {
                        "PoA MSO validUntil does not match deterministic validity cap"
                    }
                    return admitted
                }

                override fun requireRetirementReceipt(
                    receipt: String, run: String, generation: Long, references: List<*>,
                    familyKey: ECPublicKey, statusOrigin: URI, now: Instant,
                ) {
                    val key = statusKey ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                    val b64 = Base64.getUrlDecoder()
                    val b64Enc = Base64.getUrlEncoder().withoutPadding()
                    val parts = receipt.split('.')
                    require(LiveWalletCredentialAuthorization.isCompactJws(receipt))
                    val headerBytes = b64.decode(parts[0]).also { require(b64Enc.encodeToString(it) == parts[0]) }
                    val payloadBytes = b64.decode(parts[1]).also { require(b64Enc.encodeToString(it) == parts[1]) }
                    val sigBytes = b64.decode(parts[2]).also { require(b64Enc.encodeToString(it) == parts[2]) }
                    // Enforce RFC 8785 canonical JSON on protected header and payload.
                    val header = WalletWireJson.decodeResponseObject(headerBytes)
                    require(header.values.none { it == null } && json(header.mapValues { it.value!! }).contentEquals(headerBytes)) {
                        "Retirement receipt header is not RFC 8785 canonical JSON"
                    }
                    val payload = WalletWireJson.decodeResponseObject(payloadBytes)
                    require(payload.values.none { it == null } && json(payload.mapValues { it.value!! }).contentEquals(payloadBytes)) {
                        "Retirement receipt payload is not RFC 8785 canonical JSON"
                    }
                    val expectedKid = PidSigningHistory.POA_STATUS + "." +
                        LiveWalletCredentialAuthorization.b64url(LiveWalletCredentialAuthorization.sha256(key.encoded))
                    require(header == mapOf(
                        "alg" to "ES256",
                        "kid" to expectedKid,
                        "typ" to "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt",
                    ))
                    require(payload.keys == RETIREMENT_RECEIPT_CLAIMS) { "Retirement receipt claim set mismatch" }
                    val jti = payload["jti"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                    require(jti.length in 1..128 && jti.all { it in '!'..'~' }) { "Invalid retirement receipt jti" }
                    val associationId = payload["successor_batch_association_id"] as? String
                        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                    LiveCredentialWire.canonicalBase64url(associationId, 16)
                    val signedAt = Instant.ofEpochSecond(payload["iat"] as? Long ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE))
                    historyRows.requirePoaStatusSigner(run, key, signedAt)
                    val expires = Instant.ofEpochSecond(payload["exp"] as? Long ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE))
                    if (effectiveTeardown != null) {
                        require(expires == effectiveTeardown) { "Retirement receipt exp must equal planned teardown" }
                    }
                    require(
                        signedAt <= now && now < expires && payload["iss"] == statusOrigin.toASCIIString() &&
                            payload["aud"] == "SVC-STATUS" && payload["profile_id"] == LivePidPairActivation.PROFILE_ID &&
                            payload["domain"] == "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1" &&
                            payload["run_id"] == run && payload["target_status"] == "INVALID" &&
                            payload["family_dpop_jkt"] == LiveWalletCredentialAuthorization.thumbprint(familyKey) &&
                            payload["predecessor_generation_id"] == generation &&
                            payload["successor_generation_id"] == generation + 1 &&
                            payload["ordered_30_predecessor_status_references"] == references && references.size == 30,
                    )
                    require(sigBytes.size == 64 && BigInteger(1, sigBytes.copyOfRange(32, 64)) <= P256_HALF_ORDER) {
                        "Retirement receipt signature must be low-S"
                    }
                    require(Signature.getInstance("SHA256withECDSA").run {
                        initVerify(key)
                        update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                        verify(LiveCredentialProofs.p1363ToDer(sigBytes))
                    })
                }
            }
        }

        private fun parseCrl(der: ByteArray): X509CRL? = runCatching {
            (CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL).also {
                require(it.encoded.contentEquals(der))
            }
        }.getOrNull()

        private fun extractCrlNumber(crl: X509CRL): BigInteger? = runCatching {
            val raw = crl.getExtensionValue("2.5.29.20") ?: return@runCatching null
            val octets = unwrapDer(raw, 0x04)
            val intBytes = unwrapDer(octets, 0x02)
            val number = BigInteger(intBytes)
            require(number.signum() >= 0 && intBytes.size <= 20 && intBytes.contentEquals(number.toByteArray()))
            number
        }.getOrNull()

        private fun validateCrlEnvelope(
            list: X509CRL,
            roots: List<X509Certificate>,
            point: String,
            run: String,
            now: Instant,
            requireNumber: Boolean,
        ): BigInteger? {
            val from = list.thisUpdate.toInstant()
            val until = list.nextUpdate?.toInstant() ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            val issuer = roots.singleOrNull { root ->
                root.subjectX500Principal == list.issuerX500Principal &&
                    root.keyUsage?.getOrNull(6) == true &&
                    runCatching { list.verify(root.publicKey) }.isSuccess
            } ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            val pointBytes = der(0x86, point.toByteArray(Charsets.US_ASCII))
            val fullName = der(0xa0, der(0xa0, pointBytes))
            val crlPoint = der(0x04, der(0x30, fullName))
            val rootVersion = "poa-mdoc-iaca." + LiveWalletCredentialAuthorization.b64url(
                LiveWalletCredentialAuthorization.sha256(issuer.publicKey.encoded),
            )
            val namespace = der(
                0x04,
                der(
                    0x30,
                    listOf(LivePidPairActivation.PROFILE_ID, run, rootVersion, point)
                        .map { der(0x0c, it.toByteArray(Charsets.US_ASCII)) }
                        .reduce { first, second -> first + second },
                ),
            )
            val idp = list.getExtensionValue("2.5.29.28")
            val runBinding = list.getExtensionValue("1.3.6.1.4.1.55555.1.1")
            if (list.version != 2 || from > now || now >= until || Duration.between(from, until) > Duration.ofDays(1) ||
                list.criticalExtensionOIDs.orEmpty().any { it != "2.5.29.28" } ||
                (idp == null && runBinding == null) || (idp != null && !idp.contentEquals(crlPoint)) ||
                (runBinding != null && !runBinding.contentEquals(namespace))
            ) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            val number = extractCrlNumber(list)
            if (requireNumber && number == null) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            return number
        }

        private val P256_HALF_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16).shiftRight(1)

        private fun requireCrl(
            list: X509CRL, roots: List<X509Certificate>, leaf: X509Certificate, point: String, run: String, now: Instant,
        ): X509Certificate {
            validateCrlEnvelope(list, roots, point, run, now, requireNumber = true)
            val issuer = roots.singleOrNull { root ->
                root.subjectX500Principal == leaf.issuerX500Principal && root.subjectX500Principal == list.issuerX500Principal &&
                    root.keyUsage?.getOrNull(6) == true && runCatching {
                        list.verify(root.publicKey)
                        leaf.verify(root.publicKey)
                    }.isSuccess
            } ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            val pointBytes = der(0x86, point.toByteArray(Charsets.US_ASCII))
            val fullName = der(0xa0, der(0xa0, pointBytes))
            val certificatePoint = der(0x04, der(0x30, der(0x30, fullName)))
            if (!certificatePoint.contentEquals(leaf.getExtensionValue("2.5.29.31")) || list.isRevoked(leaf)) {
                throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            }
            return issuer
        }

        private fun unwrapDer(bytes: ByteArray, expectedTag: Int): ByteArray {
            require(bytes.size >= 2 && (bytes[0].toInt() and 0xff) == expectedTag)
            var pos = 1
            val first = bytes[pos++].toInt() and 0xff
            val len = if (first < 128) first else {
                val count = first and 0x7f
                require(count in 1..3 && pos + count <= bytes.size && bytes[pos].toInt() != 0)
                var size = 0
                repeat(count) { size = (size shl 8) or (bytes[pos++].toInt() and 0xff) }
                require(size >= 128)
                size
            }
            require(pos + len == bytes.size)
            return bytes.copyOfRange(pos, pos + len)
        }

        private fun der(tag: Int, bytes: ByteArray): ByteArray {
            val length = when (bytes.size) {
                in 0..127 -> byteArrayOf(bytes.size.toByte())
                in 128..255 -> byteArrayOf(0x81.toByte(), bytes.size.toByte())
                else -> byteArrayOf(0x82.toByte(), (bytes.size ushr 8).toByte(), bytes.size.toByte())
            }
            return byteArrayOf(tag.toByte()) + length + bytes
        }
    }
}
