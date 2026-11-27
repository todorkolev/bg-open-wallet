package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.SyntheticCertificateChain
import bg.openwallet.androidwallet.demo.DemoCbor
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.time.Instant

/** Local IssuerSigned mdoc with COSE-authenticated MSO and digest-bound issuer items. */
internal data class StoredMdoc(val encoded: ByteArray, val issuerRoot: ByteArray) {
    fun verify(issuer: PublicKey): VerifiedMdoc {
        val fields = DemoCbor.decode(encoded) as Map<*, *>
        require(fields.keys == setOf("nameSpaces", "issuerAuth"))
        val auth = fields["issuerAuth"] as DemoCbor.Tag
        require(auth.number == 18)
        val sign1 = auth.value as List<*>
        require(sign1.size == 4)
        val headers = sign1[1] as Map<*, *>
        require(headers.keys == setOf(33L))
        val chain = SyntheticCertificateChain(headers[33L] as ByteArray, issuerRoot)
        val leaf = chain.leaf()
        val root = chain.root()
        root.verify(root.publicKey)
        leaf.verify(root.publicKey)
        require(leaf.publicKey.encoded.contentEquals(issuer.encoded))
        val taggedMso = sign1[2] as ByteArray
        val detached = DemoCbor.encode(listOf(sign1[0], emptyMap<Int, Int>(), null, sign1[3]))
        require(CoseSign1.verifyDetached(issuer, taggedMso, detached))
        val mso = decodeTagged(DemoCbor.decode(taggedMso))
        require(mso["version"] == "1.0" && mso["digestAlgorithm"] == "SHA-256" && mso["docType"] == PID_MDOC_TYPE)

        val namespace = fields["nameSpaces"] as Map<*, *>
        require(namespace.keys == setOf(PID_MDOC_TYPE))
        val items = namespace[PID_MDOC_TYPE] as List<*>
        val digests = (mso["valueDigests"] as Map<*, *>)[PID_MDOC_TYPE] as Map<*, *>
        require(digests.size == items.size)
        val claims = items.mapIndexed { ordinal, raw ->
            val item = decodeTagged(raw)
            require(item["digestID"] == ordinal.toLong() && (item["random"] as ByteArray).size == 16)
            require(sha(DemoCbor.encode(raw)).contentEquals(digests[ordinal.toLong()] as ByteArray))
            item["elementIdentifier"] as String to item["elementValue"] as String
        }.toMap()
        require(claims.keys == PID_CLAIMS)

        val validity = mso["validityInfo"] as Map<*, *>
        val validFrom = decodeDate(validity["validFrom"])
        val validUntil = decodeDate(validity["validUntil"])
        require(validFrom == decodeDate(validity["signed"]) && validFrom < validUntil)
        leaf.checkValidity(java.util.Date.from(Instant.ofEpochSecond(validFrom)))
        leaf.checkValidity(java.util.Date.from(Instant.ofEpochSecond(validUntil)))
        val deviceKey = (mso["deviceKeyInfo"] as Map<*, *>)["deviceKey"] as Map<*, *>
        require(deviceKey[1L] == 2L && deviceKey[-1L] == 1L)
        val jwk = mapOf("kty" to "EC", "crv" to "P-256", "x" to b64(deviceKey[-2L] as ByteArray),
            "y" to b64(deviceKey[-3L] as ByteArray))
        return VerifiedMdoc(claims, validFrom, validUntil, b64(sha(json(jwk))))
    }

    data class VerifiedMdoc(val claims: Map<String, String>, val from: Long, val until: Long, val holderJkt: String)

    companion object {
        fun issue(issuer: KeyPair, holder: PublicKey, claims: Map<String, String>, from: Long, until: Long): StoredMdoc {
            val items = claims.entries.sortedBy { it.key }.mapIndexed { ordinal, (id, value) ->
                tagged(mapOf("digestID" to ordinal, "random" to OsCsprng.next(16), "elementIdentifier" to id, "elementValue" to value))
            }
            val cert = SyntheticCorePrimitives.certificate(issuer.public, reader = false)
            val encoded = issueIssuerSigned(issuer.private, cert.leafDer, holder, PID_MDOC_TYPE, items, from, until)
            return StoredMdoc(encoded, cert.rootDer)
        }

        fun issueAgeOnly(
            issuer: KeyPair,
            issuerCertificate: ByteArray,
            holder: PublicKey,
            adult: Boolean,
            from: Long,
            until: Long,
        ): ByteArray {
            val age = tagged(mapOf(
                "digestID" to 0, "random" to OsCsprng.next(32),
                "elementIdentifier" to DisclosureMinimizer.AGE_ATTRIBUTE, "elementValue" to adult,
            ))
            return issueIssuerSigned(issuer.private, issuerCertificate, holder, AGE_TYPE, listOf(age), from, until)
        }

        private fun issueIssuerSigned(
            issuer: PrivateKey,
            certificate: ByteArray,
            holder: PublicKey,
            docType: String,
            items: List<DemoCbor.Tag>,
            from: Long,
            until: Long,
        ): ByteArray {
            val digests = items.mapIndexed { index, item -> index to sha(DemoCbor.encode(item)) }.toMap()
            val jwk = ecJwk(holder)
            val mso = tagged(mapOf(
                "version" to "1.0",
                "digestAlgorithm" to "SHA-256",
                "docType" to docType,
                "valueDigests" to mapOf(docType to digests),
                "deviceKeyInfo" to mapOf("deviceKey" to mapOf(
                    1 to 2, -1 to 1, -2 to unb64(jwk.getValue("x")), -3 to unb64(jwk.getValue("y")),
                )),
                "validityInfo" to mapOf(
                    "validFrom" to DemoCbor.Tag(0, utc(from)), "signed" to DemoCbor.Tag(0, utc(from)),
                    "validUntil" to DemoCbor.Tag(0, utc(until)),
                ),
            ))
            val payload = DemoCbor.encode(mso)
            val detached = DemoCbor.decode(CoseSign1.signDetached(issuer, payload)) as List<*>
            val auth = listOf(detached[0], mapOf(33 to certificate), payload, detached[3])
            val issuerAuth = if (docType == PID_MDOC_TYPE) DemoCbor.Tag(18, auth) else auth
            return DemoCbor.encode(mapOf("nameSpaces" to mapOf(docType to items), "issuerAuth" to issuerAuth))
        }

        private fun tagged(value: Any) = DemoCbor.Tag(24, DemoCbor.encode(value))

        private fun decodeTagged(raw: Any?): Map<*, *> {
            val tag = raw as DemoCbor.Tag
            require(tag.number == 24)
            return DemoCbor.decode(tag.value as ByteArray) as Map<*, *>
        }

        private fun decodeDate(raw: Any?): Long {
            val tag = raw as DemoCbor.Tag
            require(tag.number == 0)
            return Instant.parse(tag.value as String).epochSecond
        }
    }
}
