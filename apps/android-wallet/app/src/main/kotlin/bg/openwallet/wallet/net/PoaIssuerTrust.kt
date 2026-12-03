package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.WalletWireJson
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.net.URI
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal fun interface PoaIssuerTrust {
    fun verify(issuerSigned: ByteArray, target: PublicKey, run: String, now: Instant): bg.openwallet.androidwallet.VerifiedIssuerSigned

    fun requireSeparateRoots(pidRoots: List<X509Certificate>) = Unit

    fun requireRetirementReceipt(
        receipt: String, run: String, generation: Long, references: List<*>, familyKey: java.security.interfaces.ECPublicKey,
        statusOrigin: URI, now: Instant,
    ): Unit = throw LiveRefusal(LiveIssue.TRUST_REQUIRED)

    companion object {
        fun fromRelease(roots: String, history: String, crl: String, trustOrigin: URI, statusSpki: String): PoaIssuerTrust? {
            val anchors = LiveCredentialWiring.issuerRoots(roots)
            val historyRows = PidSigningHistory.fromRelease(history) ?: return null
            val list = runCatching {
                val der = Base64.getDecoder().decode(crl)
                (CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL).also {
                    require(it.encoded.contentEquals(der))
                }
            }.getOrNull() ?: return null
            if (anchors.isEmpty()) return null
            val statusKey = LiveCredentialWiring.receiptKey(statusSpki)
            return object : PoaIssuerTrust {
                override fun requireSeparateRoots(pidRoots: List<X509Certificate>) {
                    if (anchors.any { poa -> pidRoots.any { it.publicKey.encoded.contentEquals(poa.publicKey.encoded) } }) {
                        throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                    }
                }

                override fun verify(issuerSigned: ByteArray, target: PublicKey, run: String, now: Instant):
                    bg.openwallet.androidwallet.VerifiedIssuerSigned {
                    val admitted = MdocIssuerSignedVerifier.verify(issuerSigned, anchors, target,
                        setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), now)
                    val leaf = admitted.issuerSigningCertificate
                    historyRows.requireAuthorized(run, PidSigningHistory.POA_MDOC, leaf, admitted.validFrom)
                    val expectedPoint = trustOrigin.toASCIIString().trimEnd('/') +
                        "/mdoc/${MdocIssuerSignedVerifier.AGE_DOC_TYPE}/crl/$run.crl"
                    requireCrl(list, anchors, leaf, expectedPoint, run, now)
                    return admitted
                }

                override fun requireRetirementReceipt(
                    receipt: String, run: String, generation: Long, references: List<*>,
                    familyKey: ECPublicKey, statusOrigin: URI, now: Instant,
                ) {
                    val key = statusKey ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
                    val b64 = Base64.getUrlDecoder()
                    val parts = receipt.split('.')
                    require(LiveWalletCredentialAuthorization.isCompactJws(receipt))
                    val header = WalletWireJson.decodeResponseObject(b64.decode(parts[0]))
                    val payload = WalletWireJson.decodeResponseObject(b64.decode(parts[1]))
                    val expectedKid = PidSigningHistory.POA_STATUS + "." +
                        LiveWalletCredentialAuthorization.b64url(LiveWalletCredentialAuthorization.sha256(key.encoded))
                    require(header == mapOf("alg" to "ES256", "kid" to expectedKid,
                        "typ" to "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt"))
                    val signedAt = Instant.ofEpochSecond(payload["iat"] as? Long ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE))
                    historyRows.requirePoaStatusSigner(run, key, signedAt)
                    val expires = Instant.ofEpochSecond(payload["exp"] as? Long ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE))
                    require(signedAt <= now && now < expires && payload["iss"] == statusOrigin.toASCIIString() &&
                        payload["aud"] == "SVC-STATUS" && payload["profile_id"] == LivePidPairActivation.PROFILE_ID &&
                        payload["domain"] == "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1" &&
                        payload["run_id"] == run && payload["target_status"] == "INVALID" &&
                        payload["family_dpop_jkt"] == LiveWalletCredentialAuthorization.thumbprint(familyKey) &&
                        payload["predecessor_generation_id"] == generation &&
                        payload["successor_generation_id"] == generation + 1 &&
                        payload["ordered_30_predecessor_status_references"] == references && references.size == 30)
                    require(Signature.getInstance("SHA256withECDSA").run {
                        initVerify(key)
                        update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                        verify(LiveCredentialProofs.p1363ToDer(b64.decode(parts[2])))
                    })
                }
            }
        }

        private fun requireCrl(
            list: X509CRL, roots: List<X509Certificate>, leaf: X509Certificate, point: String, run: String, now: Instant,
        ) {
            val from = list.thisUpdate.toInstant()
            val until = list.nextUpdate?.toInstant() ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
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
            val crlPoint = der(0x04, der(0x30, fullName))
            val rootVersion = "poa-mdoc-iaca." + LiveWalletCredentialAuthorization.b64url(
                LiveWalletCredentialAuthorization.sha256(issuer.publicKey.encoded),
            )
            val namespace = der(0x04, der(0x30, listOf(LivePidPairActivation.PROFILE_ID, run, rootVersion, point)
                .map { der(0x0c, it.toByteArray(Charsets.US_ASCII)) }.reduce { first, second -> first + second }))
            val idp = list.getExtensionValue("2.5.29.28")
            val runBinding = list.getExtensionValue("1.3.6.1.4.1.55555.1.1")
            if (list.version != 2 || from > now || now >= until || Duration.between(from, until) > Duration.ofDays(1) ||
                list.criticalExtensionOIDs.orEmpty().any { it != "2.5.29.28" } ||
                !certificatePoint.contentEquals(leaf.getExtensionValue("2.5.29.31")) ||
                (idp == null && runBinding == null) || (idp != null && !idp.contentEquals(crlPoint)) ||
                (runBinding != null && !runBinding.contentEquals(namespace)) || list.isRevoked(leaf)
            ) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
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
