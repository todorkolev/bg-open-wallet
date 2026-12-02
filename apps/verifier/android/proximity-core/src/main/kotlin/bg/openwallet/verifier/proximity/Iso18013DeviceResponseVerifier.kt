package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Date
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Result of a full cryptographic ISO/IEC 18013-5 `DeviceResponse` verification.
 */
data class VerifiedAgeDeviceResponse(
    val docType: String,
    val ageOver18: Boolean,
)

/**
 * Cryptographic ISO/IEC 18013-5 §8.3.2.1.2.2 `DeviceResponse` verifier.
 *
 * Enforces:
 * - `version == "1.0"`, `status == 0`, non-empty `documents`
 * - `IssuerAuth` `COSE_Sign1` (ES256) signature and Document Signer (`x5chain`) certificate chain
 *   validation against trusted IACA roots at [verificationTime]
 * - MSO `version == "1.0"`, `digestAlgorithm == "SHA-256"`, `docType` match, and
 *   `validityInfo` (`validFrom <= verificationTime < validUntil`)
 * - Every presented `IssuerSignedItem` Tag 24 CBOR SHA-256 digest matches `MSO.valueDigests`
 * - `DeviceAuth` (`deviceSignature` COSE_Sign1 or `deviceMac` COSE_Mac0) cryptographically bound
 *   to the active session's [sessionTranscript] and the MSO-certified `deviceKey`
 * - Strict extraction of the verified boolean `age_over_18` claim from a digest-verified
 *   `IssuerSignedItem`
 */
object Iso18013DeviceResponseVerifier {
    private const val MAX_DEVICE_RESPONSE_BYTES = 256 * 1024
    private const val MAX_CBOR_DEPTH = 16
    private const val COSE_ALG_ES256 = -7
    private const val COSE_ALG_HMAC_256_256 = 5
    private const val COSE_HEADER_ALG = 1
    private const val COSE_HEADER_X5CHAIN = 33
    private val EMAC_KEY_INFO = "EMacKey\u0001".toByteArray(Charsets.US_ASCII)

    fun bundledAdmittedIacaRoots(): List<X509Certificate> = listOf(SyntheticAgeHolder.load().admittedIaca)

    fun verifyAgeResponse(
        deviceResponseCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        verificationTime: Instant = Instant.now(),
        eReaderPrivateKey: PrivateKey? = null,
    ): VerifiedAgeDeviceResponse {
        require(deviceResponseCbor.isNotEmpty() && deviceResponseCbor.size <= MAX_DEVICE_RESPONSE_BYTES) {
            "DeviceResponse size out of bounds"
        }
        require(sessionTranscript.isNotEmpty()) { "SessionTranscript is required for DeviceAuth verification" }
        require(trustedIacaRoots.isNotEmpty()) { "At least one trusted IACA root is required" }

        val top = StrictCborReader(deviceResponseCbor).readStringMap()
        val version = StrictCborReader(requireNotNull(top["version"]) { "DeviceResponse missing version" }).onlyText()
        require(version == "1.0") { "Unsupported DeviceResponse version: $version" }

        val status = StrictCborReader(requireNotNull(top["status"]) { "DeviceResponse missing status" }).onlyInt()
        require(status == 0) { "DeviceResponse status is non-zero: $status" }

        val documentsBytes = requireNotNull(top["documents"]) { "DeviceResponse missing documents" }
        val documents = StrictCborReader(documentsBytes).readEncodedArray()
        require(documents.isNotEmpty()) { "DeviceResponse contains no documents" }

        for (docBytes in documents) {
            val verified = verifyDocument(
                docBytes = docBytes,
                sessionTranscript = sessionTranscript,
                trustedIacaRoots = trustedIacaRoots,
                now = verificationTime,
                eReaderPrivateKey = eReaderPrivateKey,
            )
            if (verified != null) return verified
        }
        throw IllegalArgumentException("No verified document contained a boolean age_over_18 claim")
    }

    private fun verifyDocument(
        docBytes: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        now: Instant,
        eReaderPrivateKey: PrivateKey?,
    ): VerifiedAgeDeviceResponse? {
        val doc = StrictCborReader(docBytes).readStringMap()
        val docType = StrictCborReader(requireNotNull(doc["docType"]) { "Document missing docType" }).onlyText()
        require(docType.isNotBlank()) { "Document docType must not be blank" }

        val issuerSignedBytes = requireNotNull(doc["issuerSigned"]) { "Document missing issuerSigned" }
        val deviceSignedBytes = requireNotNull(doc["deviceSigned"]) { "Document missing deviceSigned" }

        val issuerSigned = StrictCborReader(issuerSignedBytes).readStringMap()
        val issuerAuthBytes = requireNotNull(issuerSigned["issuerAuth"]) { "IssuerSigned missing issuerAuth" }
        val msoBytes = verifyIssuerAuthAndExtractMso(issuerAuthBytes, trustedIacaRoots, now)
        val parsedMso = parseAndValidateMso(msoBytes, expectedDocType = docType, now = now)

        val nameSpacesBytes = requireNotNull(issuerSigned["nameSpaces"]) { "IssuerSigned missing nameSpaces" }
        val verifiedAgeOver18 = verifyIssuerSignedItemsAndExtractAge(nameSpacesBytes, parsedMso.valueDigests)

        verifyDeviceSigned(
            deviceSignedBytes = deviceSignedBytes,
            sessionTranscript = sessionTranscript,
            docType = docType,
            certifiedDeviceKey = parsedMso.devicePublicKey,
            eReaderPrivateKey = eReaderPrivateKey,
        )

        return verifiedAgeOver18?.let { VerifiedAgeDeviceResponse(docType = docType, ageOver18 = it) }
    }

    private fun verifyIssuerAuthAndExtractMso(
        issuerAuthBytes: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        now: Instant,
    ): ByteArray {
        val reader = StrictCborReader(issuerAuthBytes)
        reader.skipOptionalTag(18)
        require(reader.readHead(4) == 4) { "IssuerAuth COSE_Sign1 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        val unprotectedHeader = reader.readEncoded()
        val payload = reader.readBytes()
        val signature = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "IssuerAuth missing alg" }).onlyInt()
        require(alg == COSE_ALG_ES256) { "Unsupported IssuerAuth algorithm: $alg" }

        val unprotectedMap = StrictCborReader(unprotectedHeader).readIntMap()
        val x5chainRaw = requireNotNull(unprotectedMap[COSE_HEADER_X5CHAIN]) { "IssuerAuth missing x5chain" }
        val certChain = parseX5Chain(x5chainRaw)
        require(certChain.isNotEmpty()) { "IssuerAuth x5chain is empty" }

        val signerCert = validateCertChain(certChain, trustedIacaRoots, now)

        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(payload),
        )
        require(EcdsaP1363.verify(signerCert.publicKey, sigStructure, signature)) {
            "IssuerAuth COSE_Sign1 signature verification failed"
        }
        return payload
    }

    private fun parseX5Chain(encoded: ByteArray): List<X509Certificate> {
        val reader = StrictCborReader(encoded)
        return when (reader.peekMajor()) {
            2 -> {
                val der = reader.readBytes()
                reader.requireEnd()
                val cert = X509Certificates.parse(der)
                require(cert.encoded.contentEquals(der)) { "Non-canonical DS certificate encoding" }
                listOf(cert)
            }
            4 -> {
                val count = reader.readHead(4)
                require(count in 1..8) { "x5chain length out of bounds: $count" }
                val certs = buildList {
                    repeat(count) {
                        val der = reader.readBytes()
                        val cert = X509Certificates.parse(der)
                        require(cert.encoded.contentEquals(der)) { "Non-canonical certificate encoding in x5chain" }
                        add(cert)
                    }
                }
                reader.requireEnd()
                certs
            }
            else -> throw IllegalArgumentException("IssuerAuth x5chain must be bstr or array of bstr")
        }
    }

    private fun validateCertChain(
        chain: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
        now: Instant,
    ): X509Certificate {
        val at = Date.from(now)
        val leaf = chain.first()
        leaf.checkValidity(at)
        require(!leaf.hasUnsupportedCriticalExtension()) { "DS certificate has unsupported critical extension" }
        require(leaf.basicConstraints < 0) { "DS certificate must not be a CA certificate" }
        require(leaf.keyUsage?.getOrNull(0) == true) { "DS certificate missing digitalSignature key usage" }
        X509Certificates.requireP256(leaf.publicKey)

        for (i in 0 until chain.lastIndex) {
            val subject = chain[i]
            val issuer = chain[i + 1]
            issuer.checkValidity(at)
            require(!issuer.hasUnsupportedCriticalExtension()) { "Intermediate CA has unsupported critical extension" }
            require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true) {
                "Intermediate certificate is not a valid CA"
            }
            require(subject.issuerX500Principal == issuer.subjectX500Principal) {
                "Certificate chain issuer/subject mismatch"
            }
            subject.verify(issuer.publicKey)
        }

        val top = chain.last()
        val matchedRoot = trustedRoots.firstOrNull { root ->
            runCatching {
                root.checkValidity(at)
                require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                require(root.subjectX500Principal == root.issuerX500Principal)
                root.verify(root.publicKey)
                if (top.encoded.contentEquals(root.encoded)) {
                    // Self-signed root included at end of x5chain (must be intermediate+leaf)
                    require(chain.size >= 2)
                } else {
                    require(root.basicConstraints >= chain.size - 1)
                    require(top.issuerX500Principal == root.subjectX500Principal)
                    top.verify(root.publicKey)
                }
                true
            }.getOrDefault(false)
        }
        requireNotNull(matchedRoot) { "Document Signer certificate does not chain to any trusted IACA root" }
        return leaf
    }

    private data class ParsedMso(
        val valueDigests: Map<String, Map<Int, ByteArray>>,
        val devicePublicKey: PublicKey,
    )

    private fun parseAndValidateMso(
        taggedOrRawMso: ByteArray,
        expectedDocType: String,
        now: Instant,
    ): ParsedMso {
        val outer = StrictCborReader(taggedOrRawMso)
        val msoBytes = if (outer.peekTag24()) {
            outer.expectTag24Bytes().also { outer.requireEnd() }
        } else {
            taggedOrRawMso
        }
        val mso = StrictCborReader(msoBytes).readStringMap()

        val version = StrictCborReader(requireNotNull(mso["version"]) { "MSO missing version" }).onlyText()
        require(version == "1.0") { "Unsupported MSO version: $version" }

        val digestAlg = StrictCborReader(requireNotNull(mso["digestAlgorithm"]) { "MSO missing digestAlgorithm" }).onlyText()
        require(digestAlg == "SHA-256") { "Unsupported MSO digestAlgorithm: $digestAlg" }

        val docType = StrictCborReader(requireNotNull(mso["docType"]) { "MSO missing docType" }).onlyText()
        require(docType == expectedDocType) { "MSO docType mismatch" }

        val validity = StrictCborReader(requireNotNull(mso["validityInfo"]) { "MSO missing validityInfo" }).readStringMap()
        val validFrom = StrictCborReader(requireNotNull(validity["validFrom"]) { "MSO missing validFrom" }).onlyDateTime()
        val validUntil = StrictCborReader(requireNotNull(validity["validUntil"]) { "MSO missing validUntil" }).onlyDateTime()
        validity["signed"]?.let { signedBytes ->
            val signed = StrictCborReader(signedBytes).onlyDateTime()
            require(!signed.isAfter(validUntil)) { "MSO signed timestamp exceeds validUntil" }
        }
        require(!now.isBefore(validFrom) && now.isBefore(validUntil)) {
            "MSO validity window invalid at verification time"
        }

        val valueDigestsMap = StrictCborReader(requireNotNull(mso["valueDigests"]) { "MSO missing valueDigests" })
            .readStringMap()
        val parsedDigests = buildMap<String, Map<Int, ByteArray>> {
            for ((ns, digestMapBytes) in valueDigestsMap) {
                val perDigest = StrictCborReader(digestMapBytes).readIntMap().mapValues { (_, digestBytes) ->
                    val hash = StrictCborReader(digestBytes).onlyBytes()
                    require(hash.size == 32) { "SHA-256 digest in MSO must be 32 bytes" }
                    hash
                }
                put(ns, perDigest)
            }
        }

        val deviceKeyInfo = StrictCborReader(requireNotNull(mso["deviceKeyInfo"]) { "MSO missing deviceKeyInfo" })
            .readStringMap()
        val deviceKeyBytes = requireNotNull(deviceKeyInfo["deviceKey"]) { "MSO deviceKeyInfo missing deviceKey" }
        val devicePublicKey = decodeCoseP256PublicKey(deviceKeyBytes)

        return ParsedMso(valueDigests = parsedDigests, devicePublicKey = devicePublicKey)
    }

    private fun verifyIssuerSignedItemsAndExtractAge(
        nameSpacesBytes: ByteArray,
        valueDigests: Map<String, Map<Int, ByteArray>>,
    ): Boolean? {
        val namespaces = StrictCborReader(nameSpacesBytes).readStringMap()
        require(namespaces.isNotEmpty()) { "IssuerSigned nameSpaces is empty" }
        var verifiedAge: Boolean? = null

        for ((ns, itemArrayBytes) in namespaces) {
            val expectedForNs = requireNotNull(valueDigests[ns]) { "Namespace $ns missing from MSO valueDigests" }
            val encodedItems = StrictCborReader(itemArrayBytes).readEncodedArray()
            require(encodedItems.isNotEmpty()) { "Namespace $ns has no IssuerSignedItems" }

            for (itemTag24Bytes in encodedItems) {
                val itemReader = StrictCborReader(itemTag24Bytes)
                val innerItemBytes = itemReader.expectTag24Bytes()
                itemReader.requireEnd()

                val itemMap = StrictCborReader(innerItemBytes).readStringMap()
                val digestId = StrictCborReader(requireNotNull(itemMap["digestID"]) { "Item missing digestID" }).onlyInt()
                val random = StrictCborReader(requireNotNull(itemMap["random"]) { "Item missing random" }).onlyBytes()
                require(random.size >= 16) { "IssuerSignedItem random salt too short" }
                val identifier = StrictCborReader(
                    requireNotNull(itemMap["elementIdentifier"]) { "Item missing elementIdentifier" },
                ).onlyText()
                val elementValueBytes = requireNotNull(itemMap["elementValue"]) { "Item missing elementValue" }

                val expectedDigest = requireNotNull(expectedForNs[digestId]) {
                    "digestID $digestId in namespace $ns missing from MSO valueDigests"
                }
                val actualDigest = MessageDigest.getInstance("SHA-256").digest(itemTag24Bytes)
                require(MessageDigest.isEqual(expectedDigest, actualDigest)) {
                    "IssuerSignedItem SHA-256 digest mismatch for $identifier"
                }

                if (identifier == DisclosureMinimizer.AGE_ATTRIBUTE) {
                    val value = StrictCborReader(elementValueBytes).onlyBoolean()
                    require(verifiedAge == null || verifiedAge == value) {
                        "Conflicting age_over_18 claims in DeviceResponse"
                    }
                    verifiedAge = value
                }
            }
        }
        return verifiedAge
    }

    private fun verifyDeviceSigned(
        deviceSignedBytes: ByteArray,
        sessionTranscript: ByteArray,
        docType: String,
        certifiedDeviceKey: PublicKey,
        eReaderPrivateKey: PrivateKey?,
    ) {
        val deviceSigned = StrictCborReader(deviceSignedBytes).readStringMap()
        val deviceNameSpacesBytes = requireNotNull(deviceSigned["nameSpaces"]) { "DeviceSigned missing nameSpaces" }
        // Validate DeviceNameSpacesBytes is a Tag 24 wrapped CBOR bstr
        val nsReader = StrictCborReader(deviceNameSpacesBytes)
        nsReader.expectTag24Bytes()
        nsReader.requireEnd()

        val deviceAuthBytes = requireNotNull(deviceSigned["deviceAuth"]) { "DeviceSigned missing deviceAuth" }
        val deviceAuth = StrictCborReader(deviceAuthBytes).readStringMap()

        val deviceAuthentication = CborEncoding.array(
            CborEncoding.text("DeviceAuthentication"),
            sessionTranscript,
            CborEncoding.text(docType),
            deviceNameSpacesBytes,
        )
        val deviceAuthenticationBytes = tag24(CborEncoding.bytes(deviceAuthentication))

        val deviceSignature = deviceAuth["deviceSignature"]
        val deviceMac = deviceAuth["deviceMac"]
        when {
            deviceSignature != null -> verifyDeviceSignature(
                coseSign1Bytes = deviceSignature,
                deviceAuthenticationBytes = deviceAuthenticationBytes,
                certifiedDeviceKey = certifiedDeviceKey,
            )
            deviceMac != null -> verifyDeviceMac(
                coseMac0Bytes = deviceMac,
                deviceAuthenticationBytes = deviceAuthenticationBytes,
                sessionTranscript = sessionTranscript,
                certifiedDeviceKey = certifiedDeviceKey,
                eReaderPrivateKey = eReaderPrivateKey,
            )
            else -> throw IllegalArgumentException("DeviceAuth must include deviceSignature or deviceMac")
        }
    }

    private fun verifyDeviceSignature(
        coseSign1Bytes: ByteArray,
        deviceAuthenticationBytes: ByteArray,
        certifiedDeviceKey: PublicKey,
    ) {
        val reader = StrictCborReader(coseSign1Bytes)
        reader.skipOptionalTag(18)
        require(reader.readHead(4) == 4) { "deviceSignature COSE_Sign1 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        reader.readEncoded() // unprotected header map
        reader.expectNull()
        val signature = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "deviceSignature missing alg" }).onlyInt()
        require(alg == COSE_ALG_ES256) { "Unsupported deviceSignature algorithm: $alg" }

        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(deviceAuthenticationBytes),
        )
        require(EcdsaP1363.verify(certifiedDeviceKey, sigStructure, signature)) {
            "DeviceAuth deviceSignature verification failed"
        }
    }

    private fun verifyDeviceMac(
        coseMac0Bytes: ByteArray,
        deviceAuthenticationBytes: ByteArray,
        sessionTranscript: ByteArray,
        certifiedDeviceKey: PublicKey,
        eReaderPrivateKey: PrivateKey?,
    ) {
        val readerPrivate = requireNotNull(eReaderPrivateKey) {
            "Ephemeral reader private key required for DeviceAuth deviceMac verification"
        }
        val reader = StrictCborReader(coseMac0Bytes)
        reader.skipOptionalTag(17)
        require(reader.readHead(4) == 4) { "deviceMac COSE_Mac0 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        reader.readEncoded() // unprotected header map
        reader.expectNull()
        val tag = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "deviceMac missing alg" }).onlyInt()
        require(alg == COSE_ALG_HMAC_256_256) { "Unsupported deviceMac algorithm: $alg" }

        val secret = KeyAgreement.getInstance("ECDH").run {
            init(readerPrivate)
            doPhase(certifiedDeviceKey, true)
            generateSecret()
        }
        val salt = MessageDigest.getInstance("SHA-256").digest(tag24(CborEncoding.bytes(sessionTranscript)))
        var prk: ByteArray? = null
        var eMacKey: ByteArray? = null
        try {
            prk = hmacSha256(salt, secret)
            eMacKey = hmacSha256(prk, EMAC_KEY_INFO)
            val macStructure = CborEncoding.array(
                CborEncoding.text("MAC0"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(deviceAuthenticationBytes),
            )
            val expectedTag = hmacSha256(eMacKey, macStructure)
            try {
                require(MessageDigest.isEqual(expectedTag, tag)) { "DeviceAuth deviceMac verification failed" }
            } finally {
                expectedTag.fill(0)
            }
        } finally {
            secret.fill(0)
            salt.fill(0)
            prk?.fill(0)
            eMacKey?.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(data)
    }

    private fun tag24(value: ByteArray): ByteArray = byteArrayOf(0xD8.toByte(), 0x18) + value

    private fun decodeCoseP256PublicKey(coseBytes: ByteArray): PublicKey {
        val entries = StrictCborReader(coseBytes).readIntMap()
        val kty = StrictCborReader(requireNotNull(entries[1]) { "COSE_Key missing kty" }).onlyInt()
        val crv = StrictCborReader(requireNotNull(entries[-1]) { "COSE_Key missing crv" }).onlyInt()
        require(kty == 2 && crv == 1) { "MSO deviceKey must be EC2 P-256" }
        val x = StrictCborReader(requireNotNull(entries[-2]) { "COSE_Key missing x" }).onlyBytes()
        val y = StrictCborReader(requireNotNull(entries[-3]) { "COSE_Key missing y" }).onlyBytes()
        require(x.size == 32 && y.size == 32) { "P-256 deviceKey coordinates must be 32 bytes" }
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        return KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), params),
        )
    }

    private class StrictCborReader(private val src: ByteArray) {
        private var pos = 0

        fun peekMajor(): Int = peek() ushr 5

        fun peekTag24(): Boolean = pos + 1 < src.size &&
            src[pos] == 0xD8.toByte() && src[pos + 1] == 0x18.toByte()

        fun skipOptionalTag(expectedTag: Int) {
            if (pos < src.size && (src[pos].toInt() and 0xE0) == 0xC0) {
                val tag = readHead(6)
                require(tag == expectedTag) { "Unexpected CBOR tag: $tag (expected $expectedTag)" }
            }
        }

        fun expectTag24Bytes(): ByteArray {
            val tag = readHead(6)
            require(tag == 24) { "Expected CBOR Tag 24" }
            return readBytes()
        }

        fun expectNull() {
            require(next() == 0xF6) { "Expected CBOR null" }
        }

        fun readHead(expectedMajor: Int): Int {
            val h = next()
            require(h ushr 5 == expectedMajor) { "Unexpected CBOR major type ${h ushr 5} (expected $expectedMajor)" }
            return readLength(h and 0x1F)
        }

        private fun readLength(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> next()
            25 -> (next() shl 8) or next()
            26 -> {
                val v = ((next().toLong() and 0xFFL) shl 24) or
                    ((next().toLong() and 0xFFL) shl 16) or
                    ((next().toLong() and 0xFFL) shl 8) or
                    (next().toLong() and 0xFFL)
                require(v in 0L..MAX_DEVICE_RESPONSE_BYTES.toLong()) { "CBOR length out of bounds" }
                v.toInt()
            }
            else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
        }

        fun readInt(): Int = when (peekMajor()) {
            0 -> readHead(0)
            1 -> -1 - readHead(1)
            else -> throw IllegalArgumentException("Expected CBOR integer")
        }

        fun readBytes(): ByteArray {
            val len = readHead(2)
            require(len in 0..(src.size - pos)) { "Truncated CBOR bstr" }
            return src.copyOfRange(pos, pos + len).also { pos += len }
        }

        fun readText(): String {
            val len = readHead(3)
            require(len in 0..(src.size - pos)) { "Truncated CBOR tstr" }
            return src.copyOfRange(pos, pos + len).toString(Charsets.UTF_8).also { pos += len }
        }

        fun readBoolean(): Boolean = when (val b = next()) {
            0xF4 -> false
            0xF5 -> true
            else -> throw IllegalArgumentException("Expected CBOR boolean, got 0x%02x".format(b))
        }

        fun readDateTime(): Instant {
            val tag = readHead(6)
            require(tag == 0) { "Expected CBOR Tag 0 tdate" }
            val text = readText()
            return try {
                Instant.parse(text)
            } catch (e: DateTimeParseException) {
                throw IllegalArgumentException("Invalid MSO date-time", e)
            }
        }

        fun readEncoded(): ByteArray {
            val start = pos
            skipItem(0)
            return src.copyOfRange(start, pos)
        }

        fun readEncodedArray(): List<ByteArray> {
            val count = readHead(4)
            require(count in 0..256) { "CBOR array size out of bounds" }
            val items = ArrayList<ByteArray>(count)
            repeat(count) { items += readEncoded() }
            requireEnd()
            return items
        }

        fun readStringMap(): Map<String, ByteArray> {
            val count = readHead(5)
            require(count in 0..256) { "CBOR map size out of bounds" }
            val map = LinkedHashMap<String, ByteArray>(count)
            repeat(count) {
                val key = readText()
                require(key !in map) { "Duplicate CBOR map key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun readIntMap(): Map<Int, ByteArray> {
            val count = readHead(5)
            require(count in 0..256) { "CBOR map size out of bounds" }
            val map = LinkedHashMap<Int, ByteArray>(count)
            repeat(count) {
                val key = readInt()
                require(key !in map) { "Duplicate CBOR int map key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun onlyText(): String = readText().also { requireEnd() }
        fun onlyInt(): Int = readInt().also { requireEnd() }
        fun onlyBytes(): ByteArray = readBytes().also { requireEnd() }
        fun onlyBoolean(): Boolean = readBoolean().also { requireEnd() }
        fun onlyDateTime(): Instant = readDateTime().also { requireEnd() }

        fun requireEnd() = require(pos == src.size) { "Trailing CBOR bytes" }

        private fun skipItem(depth: Int) {
            require(depth <= MAX_CBOR_DEPTH) { "CBOR nesting depth exceeded" }
            val h = next()
            val major = h ushr 5
            val ai = h and 0x1F
            when (major) {
                0, 1 -> readLength(ai)
                2, 3 -> {
                    val len = readLength(ai)
                    require(len in 0..(src.size - pos)) { "Truncated CBOR string" }
                    pos += len
                }
                4 -> {
                    val count = readLength(ai)
                    require(count in 0..256) { "CBOR array length out of bounds" }
                    repeat(count) { skipItem(depth + 1) }
                }
                5 -> {
                    val count = readLength(ai)
                    require(count in 0..256) { "CBOR map length out of bounds" }
                    repeat(count) {
                        skipItem(depth + 1)
                        skipItem(depth + 1)
                    }
                }
                6 -> {
                    readLength(ai)
                    skipItem(depth + 1)
                }
                7 -> when (ai) {
                    in 0..23 -> Unit
                    24 -> next()
                    25 -> repeat(2) { next() }
                    26 -> repeat(4) { next() }
                    27 -> repeat(8) { next() }
                    else -> throw IllegalArgumentException("Unsupported CBOR simple value: $ai")
                }
            }
        }

        private fun peek(): Int {
            require(pos < src.size) { "Truncated CBOR" }
            return src[pos].toInt() and 0xFF
        }

        private fun next(): Int = peek().also { pos++ }
    }
}
