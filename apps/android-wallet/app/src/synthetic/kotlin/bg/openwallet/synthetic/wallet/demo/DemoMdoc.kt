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
    fun verify(
        issuer: PublicKey,
        expectedDocType: String = PID_MDOC_TYPE,
        expectedClaims: Set<String> = PID_CLAIMS,
    ): VerifiedMdoc {
        val fields = DemoCbor.decode(encoded) as Map<*, *>
        require(fields.keys == setOf("nameSpaces", "issuerAuth"))
        val verifiedAuth = verifyIssuerAuth(fields["issuerAuth"], issuer, issuerRoot, expectedDocType)

        val namespace = fields["nameSpaces"] as Map<*, *>
        require(namespace.keys == setOf(expectedDocType))
        val items = namespace[expectedDocType] as List<*>
        val digests = (verifiedAuth.mso["valueDigests"] as Map<*, *>)[expectedDocType] as Map<*, *>
        require(digests.size == items.size)
        val claims = items.mapIndexed { ordinal, raw ->
            val item = decodeTagged(raw)
            require(item["digestID"] == ordinal.toLong() && (item["random"] as ByteArray).size == 16)
            require(sha(DemoCbor.encode(raw)).contentEquals(digests[ordinal.toLong()] as ByteArray))
            item["elementIdentifier"] as String to item["elementValue"] as String
        }.toMap()
        require(claims.keys == expectedClaims)
        return VerifiedMdoc(claims, verifiedAuth.validFrom, verifiedAuth.validUntil, verifiedAuth.holderJkt, verifiedAuth.devicePublicKey)
    }

    fun presentSelective(
        fields: Set<String>,
        holderPrivate: PrivateKey,
        nonce: String,
        clientId: String,
        docType: String,
    ): ByteArray {
        val decoded = DemoCbor.decode(encoded) as Map<*, *>
        val namespace = decoded["nameSpaces"] as Map<*, *>
        val items = namespace[docType] as List<*>
        val filtered = items.filter { raw ->
            val item = decodeTagged(raw)
            (item["elementIdentifier"] as String) in fields
        }
        val selectedIds = filtered.map { decodeTagged(it)["elementIdentifier"] as String }.toSet()
        require(selectedIds == fields) { "Requested mDoc claims not satisfied" }
        val deviceAuthBytes = deviceAuthenticationBytes(clientId, nonce, docType)
        val deviceSignature = CoseSign1.signDetached(holderPrivate, deviceAuthBytes)
        val deviceResponse = mapOf(
            "version" to "1.0",
            "documents" to listOf(
                mapOf(
                    "docType" to docType,
                    "issuerSigned" to mapOf(
                        "nameSpaces" to mapOf(docType to filtered),
                        "issuerAuth" to requireNotNull(decoded["issuerAuth"]),
                    ),
                    "deviceSigned" to mapOf(
                        "nameSpaces" to tagged(emptyMap<String, Any>()),
                        "deviceAuth" to mapOf("deviceSignature" to deviceSignature),
                    ),
                ),
            ),
            "status" to 0,
        )
        return DemoCbor.encode(deviceResponse)
    }

    data class VerifiedMdoc(
        val claims: Map<String, String>,
        val from: Long,
        val until: Long,
        val holderJkt: String,
        val devicePublicKey: PublicKey,
    )

    private data class VerifiedIssuerAuth(
        val mso: Map<*, *>,
        val validFrom: Long,
        val validUntil: Long,
        val holderJkt: String,
        val devicePublicKey: PublicKey,
    )

    companion object {
        fun issue(
            issuer: KeyPair,
            holder: PublicKey,
            claims: Map<String, String>,
            from: Long,
            until: Long,
            docType: String = PID_MDOC_TYPE,
        ): StoredMdoc {
            val items = claims.entries.sortedBy { it.key }.mapIndexed { ordinal, (id, value) ->
                tagged(mapOf("digestID" to ordinal, "random" to OsCsprng.next(16), "elementIdentifier" to id, "elementValue" to value))
            }
            val cert = SyntheticCorePrimitives.certificate(issuer.public, reader = false)
            val encoded = issueIssuerSigned(issuer.private, cert.leafDer, holder, docType, items, from, until)
            return StoredMdoc(encoded, cert.rootDer)
        }

        fun verifySelectivePresentation(
            presentationBytes: ByteArray,
            issuer: PublicKey,
            issuerRoot: ByteArray,
            expectedDocType: String,
            expectedClaims: Set<String>,
            expectedNonce: String,
            expectedClientId: String,
            now: Long,
        ): Map<String, String> {
            val response = DemoCbor.decode(presentationBytes) as Map<*, *>
            require(response["version"] == "1.0" && response["status"] == 0L)
            val documents = response["documents"] as List<*>
            require(documents.size == 1)
            val document = documents.single() as Map<*, *>
            require(document["docType"] == expectedDocType)
            val issuerSigned = document["issuerSigned"] as Map<*, *>
            val verifiedAuth = verifyIssuerAuth(issuerSigned["issuerAuth"], issuer, issuerRoot, expectedDocType, now)

            val namespace = issuerSigned["nameSpaces"] as Map<*, *>
            require(namespace.keys == setOf(expectedDocType))
            val items = namespace[expectedDocType] as List<*>
            val digests = (verifiedAuth.mso["valueDigests"] as Map<*, *>)[expectedDocType] as Map<*, *>
            val disclosed = linkedMapOf<String, String>()
            for (raw in items) {
                val item = decodeTagged(raw)
                val digestId = item["digestID"] as Long
                require((item["random"] as ByteArray).size == 16)
                val expectedDigest = digests[digestId] as ByteArray
                require(sha(DemoCbor.encode(raw)).contentEquals(expectedDigest))
                val id = item["elementIdentifier"] as String
                require(id !in disclosed)
                disclosed[id] = item["elementValue"] as String
            }
            require(disclosed.keys == expectedClaims)

            val deviceSigned = document["deviceSigned"] as Map<*, *>
            require(deviceSigned.keys == setOf("nameSpaces", "deviceAuth"))
            require(DemoCbor.encode(deviceSigned["nameSpaces"]).contentEquals(DemoCbor.encode(tagged(emptyMap<String, Any>()))))
            val deviceAuth = deviceSigned["deviceAuth"] as Map<*, *>
            require(deviceAuth.keys == setOf("deviceSignature"))
            val deviceSignature = deviceAuth["deviceSignature"] as ByteArray
            val deviceAuthBytes = deviceAuthenticationBytes(expectedClientId, expectedNonce, expectedDocType)
            require(CoseSign1.verifyDetached(verifiedAuth.devicePublicKey, deviceAuthBytes, deviceSignature))
            return disclosed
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

        private fun verifyIssuerAuth(
            rawIssuerAuth: Any?,
            issuer: PublicKey,
            issuerRoot: ByteArray,
            expectedDocType: String,
            now: Long? = null,
        ): VerifiedIssuerAuth {
            val auth = rawIssuerAuth as DemoCbor.Tag
            require(auth.number == 18)
            val sign1 = auth.value as List<*>
            require(sign1.size == 4)
            val headers = sign1[1] as Map<*, *>
            require(headers.keys == setOf(33L))
            val chain = SyntheticCertificateChain(headers[33L] as ByteArray, issuerRoot)
            val leaf = chain.leaf()
            val root = chain.root()
            require(root.subjectX500Principal == root.issuerX500Principal) { "mDoc root is not self-issued" }
            require(root.basicConstraints >= 0) { "mDoc root is not a CA" }
            require(root.keyUsage?.getOrNull(5) == true) { "mDoc root lacks keyCertSign" }
            require(!root.hasUnsupportedCriticalExtension()) { "mDoc root has unsupported critical extension" }
            require(leaf.issuerX500Principal == root.subjectX500Principal) { "mDoc leaf issuer mismatch" }
            require(leaf.basicConstraints < 0) { "mDoc leaf must be an end-entity certificate" }
            require(leaf.keyUsage?.getOrNull(0) == true) { "mDoc leaf lacks digitalSignature keyUsage" }
            require(leaf.sigAlgOID == "1.2.840.10045.4.3.2") { "mDoc leaf is not ECDSA/SHA-256" }
            require(!leaf.hasUnsupportedCriticalExtension()) { "mDoc leaf has unsupported critical extension" }
            root.verify(root.publicKey)
            leaf.verify(root.publicKey)
            require(leaf.publicKey.encoded.contentEquals(issuer.encoded))
            val taggedMso = sign1[2] as ByteArray
            val detached = DemoCbor.encode(listOf(sign1[0], emptyMap<Int, Int>(), null, sign1[3]))
            require(CoseSign1.verifyDetached(issuer, taggedMso, detached))
            val mso = decodeTagged(DemoCbor.decode(taggedMso))
            require(mso["version"] == "1.0" && mso["digestAlgorithm"] == "SHA-256" && mso["docType"] == expectedDocType)

            val validity = mso["validityInfo"] as Map<*, *>
            val validFrom = decodeDate(validity["validFrom"])
            val validUntil = decodeDate(validity["validUntil"])
            require(validFrom == decodeDate(validity["signed"]) && validFrom < validUntil)
            val fromDate = java.util.Date.from(Instant.ofEpochSecond(validFrom))
            val untilDate = java.util.Date.from(Instant.ofEpochSecond(validUntil))
            root.checkValidity(fromDate)
            root.checkValidity(untilDate)
            leaf.checkValidity(fromDate)
            leaf.checkValidity(untilDate)
            if (now != null) {
                require(now in validFrom until validUntil) { "mDoc credential is outside its validity window" }
                val nowDate = java.util.Date(now * 1000L)
                root.checkValidity(nowDate)
                leaf.checkValidity(nowDate)
            }
            val deviceKey = (mso["deviceKeyInfo"] as Map<*, *>)["deviceKey"] as Map<*, *>
            require(deviceKey[1L] == 2L && deviceKey[-1L] == 1L)
            val x = deviceKey[-2L] as ByteArray
            val y = deviceKey[-3L] as ByteArray
            val jwk = mapOf("kty" to "EC", "crv" to "P-256", "x" to b64(x), "y" to b64(y))
            return VerifiedIssuerAuth(mso, validFrom, validUntil, b64(sha(json(jwk))), ecPublicKeyFromCoordinates(x, y))
        }

        private fun deviceAuthenticationBytes(clientId: String, nonce: String, docType: String): ByteArray {
            val sessionTranscript = listOf(null, null, listOf("OID4VPHandover", clientId, nonce))
            return DemoCbor.encode(tagged(listOf("DeviceAuthentication", sessionTranscript, docType, tagged(emptyMap<String, Any>()))))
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
            val issuerAuth = if (docType == AGE_TYPE) auth else DemoCbor.Tag(18, auth)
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
