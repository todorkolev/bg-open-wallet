package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class OpenId4VpRejection {
    JAR_ABSENT,
    JAR_UNPARSEABLE,
    JAR_UNSIGNED,
    JAR_SIGNATURE_INVALID,
    X5C_ABSENT,
    X5C_CHAIN_INVALID,
    X5C_ROOT_INCLUDED,
    KID_PROHIBITED,
    CLIENT_ID_DIGEST_MISMATCH,
    PROJECTION_SIGNATURE_INVALID,
    LEAF_DER_BINDING_MISMATCH,
    LEAF_SPKI_BINDING_MISMATCH,
    CERTIFICATE_POLICY_MISMATCH,
    REQUEST_URI_MISMATCH,
    REQUEST_PROFILE_MISMATCH,
    CERTIFICATE_STALE,
    CERTIFICATE_REVOKED,
    IAT_MISSING,
    EXP_MISSING,
    EXP_NOT_IAT_PLUS_300,
    IAT_IN_FUTURE,
    REQUEST_OBJECT_EXPIRED,
    DCQL_NOT_SATISFIED,
    UNSUPPORTED_RESPONSE_ALGORITHM,
    UNSUPPORTED_RESPONSE_CURVE,
    RESPONSE_ENCRYPTION_DOWNGRADE,
}

class OpenId4VpRefusal(val reason: OpenId4VpRejection) : IllegalArgumentException(reason.name)

enum class AccessCertificateStatus { CURRENT, REVOKED }

data class SignedRelyingPartyProjection(
    val rpId: String,
    val serviceId: String,
    val serviceInstanceId: String,
    val intendedUse: String,
    val policyVersion: String,
    val responseUriPrefix: String,
    val allowedAttributes: Set<String>,
    val pidAuthorityKeyIdentifier: ByteArray,
    val leafDerSha256: String,
    val leafSpkiSha256: String,
    val validFrom: Long,
    val validUntil: Long,
    val certificateStatus: AccessCertificateStatus,
    val signerPublicKey: java.security.PublicKey,
    val signature: ByteArray,
)

data class OpenId4VpTrust(
    val acceptedRootDer: ByteArray,
    val projection: SignedRelyingPartyProjection,
)

data class ValidatedOpenId4VpRequest(
    val issuedAt: Long,
    val expiresAt: Long,
    val clientId: String,
    val nonce: String,
    val state: String,
    val responseUri: String,
    val responseKeyId: String,
    val responsePublicKey: ECPublicKey,
    val requestedClaims: Set<String>,
)

fun interface OpenId4VpEntropy {
    fun bytes(size: Int): ByteArray
}

object SecureOpenId4VpEntropy : OpenId4VpEntropy {
    private val random = SecureRandom()
    override fun bytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)
}

object OpenId4VpRequestValidator {
    private const val TTL = 300L
    private const val REQUEST_URI_PREFIX = "https://egov-login.rp.bg-open-wallet.test/oid4vp/request/"
    private val REQUEST_ID_PATTERN = Regex("^[A-Za-z0-9_-]{1,128}$")
    private val claims = listOf("family_name", "given_name", "personal_administrative_number")
    private val headerFields = setOf("alg", "typ", "x5c")

    fun validate(
        requestUri: String,
        invocationClientId: String,
        jarBytes: ByteArray,
        trust: OpenId4VpTrust,
        trustedNow: Long,
    ): ValidatedOpenId4VpRequest {
        if (jarBytes.isEmpty()) reject(OpenId4VpRejection.JAR_ABSENT)
        if (!requestUri.startsWith(REQUEST_URI_PREFIX)) {
            reject(OpenId4VpRejection.REQUEST_URI_MISMATCH)
        }
        val requestId = requestUri.removePrefix(REQUEST_URI_PREFIX)
        if (!REQUEST_ID_PATTERN.matches(requestId)) {
            reject(OpenId4VpRejection.REQUEST_URI_MISMATCH)
        }
        val compact = parseCompact(jarBytes)
        val header = parseObject(compact.header, OpenId4VpRejection.JAR_UNPARSEABLE)
        if ("kid" in header.values) reject(OpenId4VpRejection.KID_PROHIBITED)
        if (header.values.keys != headerFields || header.string("alg") != "ES256" ||
            header.string("typ") != "oauth-authz-req+jwt") reject(OpenId4VpRejection.JAR_UNPARSEABLE)
        val x5c = header.array("x5c").values.map { (it as? JsonString)?.value ?: reject(OpenId4VpRejection.JAR_UNPARSEABLE) }
        if (x5c.isEmpty()) reject(OpenId4VpRejection.X5C_ABSENT)
        val certificateBytes = x5c.map(::decodeStandardBase64)
        if (certificateBytes.any { it.contentEquals(trust.acceptedRootDer) }) reject(OpenId4VpRejection.X5C_ROOT_INCLUDED)
        val payload = parseObject(compact.payload, OpenId4VpRejection.JAR_UNPARSEABLE)
        val iat = payload.optionalNumber("iat") ?: reject(OpenId4VpRejection.IAT_MISSING)
        val exp = payload.optionalNumber("exp") ?: reject(OpenId4VpRejection.EXP_MISSING)
        if (exp != iat + TTL) reject(OpenId4VpRejection.EXP_NOT_IAT_PLUS_300)
        if (iat > trustedNow) reject(OpenId4VpRejection.IAT_IN_FUTURE)
        if (trustedNow >= exp) reject(OpenId4VpRejection.REQUEST_OBJECT_EXPIRED)
        val certificates = validateCertificatePath(certificateBytes, trust.acceptedRootDer, iat, exp)
        val leaf = certificates.first()
        val projection = trust.projection
        verifyProjection(projection)
        if (projection.certificateStatus == AccessCertificateStatus.REVOKED) reject(OpenId4VpRejection.CERTIFICATE_REVOKED)
        if (trustedNow !in projection.validFrom until projection.validUntil) reject(OpenId4VpRejection.CERTIFICATE_STALE)
        if (projection.leafDerSha256 != Encoding.lowercaseHex(Encoding.sha256(certificateBytes.first()))) {
            reject(OpenId4VpRejection.LEAF_DER_BINDING_MISMATCH)
        }
        if (projection.leafSpkiSha256 != Encoding.lowercaseHex(Encoding.sha256(leaf.publicKey.encoded))) {
            reject(OpenId4VpRejection.LEAF_SPKI_BINDING_MISMATCH)
        }
        if (!validPolicyProjection(projection)) reject(OpenId4VpRejection.CERTIFICATE_POLICY_MISMATCH)
        if (!verifyEs256(compact.signingInput, compact.signature, leaf.publicKey)) {
            reject(OpenId4VpRejection.JAR_SIGNATURE_INVALID)
        }

        val clientId = payload.string("client_id")
        val expectedClientId = "x509_hash:${Encoding.base64Url(Encoding.sha256(certificateBytes.first()))}"
        if (clientId != expectedClientId || invocationClientId != expectedClientId) {
            reject(OpenId4VpRejection.CLIENT_ID_DIGEST_MISMATCH)
        }
        val responseUri = payload.string("response_uri")
        if (payload.string("aud") != "https://self-issued.me/v2" || payload.string("response_type") != "vp_token" ||
            payload.string("response_mode") != "direct_post.jwt" ||
            responseUri != projection.responseUriPrefix + requestId) {
            reject(OpenId4VpRejection.REQUEST_PROFILE_MISMATCH)
        }
        validateDcql(payload.objectValue("dcql_query"), projection)
        val responseKey = validateClientMetadata(payload.objectValue("client_metadata"))
        return ValidatedOpenId4VpRequest(
            iat,
            exp,
            clientId,
            payload.string("nonce").also { requireExactB64(it, 32, OpenId4VpRejection.JAR_UNPARSEABLE) },
            payload.string("state").also { requireExactB64(it, 32, OpenId4VpRejection.JAR_UNPARSEABLE) },
            responseUri,
            responseKey.first,
            responseKey.second,
            claims.toSet(),
        )
    }

    private data class CompactJws(
        val header: ByteArray,
        val payload: ByteArray,
        val signature: ByteArray,
        val signingInput: ByteArray,
    )

    private fun parseCompact(bytes: ByteArray): CompactJws {
        val text = bytes.toString(StandardCharsets.US_ASCII)
        if (!text.toByteArray(StandardCharsets.US_ASCII).contentEquals(bytes)) reject(OpenId4VpRejection.JAR_UNPARSEABLE)
        val parts = text.split('.', limit = 4)
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty()) reject(OpenId4VpRejection.JAR_UNPARSEABLE)
        if (parts[2].isEmpty()) reject(OpenId4VpRejection.JAR_UNSIGNED)
        return try {
            val signature = Encoding.decodeBase64Url(parts[2], "JAR signature")
            if (signature.size != EcdsaP1363.SIGNATURE_BYTES) reject(OpenId4VpRejection.JAR_SIGNATURE_INVALID)
            CompactJws(
                Encoding.decodeBase64Url(parts[0], "JAR header"),
                Encoding.decodeBase64Url(parts[1], "JAR payload"),
                signature,
                "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII),
            )
        } catch (refusal: OpenId4VpRefusal) {
            throw refusal
        } catch (_: Exception) {
            reject(OpenId4VpRejection.JAR_UNPARSEABLE)
        }
    }

    private fun parseObject(bytes: ByteArray, reason: OpenId4VpRejection): JsonObject = try {
        CanonicalJson.parseCanonical(bytes, "JAR JSON") as? JsonObject ?: reject(reason)
    } catch (refusal: OpenId4VpRefusal) {
        throw refusal
    } catch (_: Exception) {
        reject(reason)
    }

    private fun decodeStandardBase64(value: String): ByteArray = try {
        val decoded = Base64.getDecoder().decode(value)
        if (Base64.getEncoder().encodeToString(decoded) != value) reject(OpenId4VpRejection.JAR_UNPARSEABLE)
        decoded
    } catch (refusal: OpenId4VpRefusal) {
        throw refusal
    } catch (_: Exception) {
        reject(OpenId4VpRejection.JAR_UNPARSEABLE)
    }

    private fun validateCertificatePath(
        chainBytes: List<ByteArray>,
        rootBytes: ByteArray,
        intervalStart: Long,
        intervalEnd: Long,
    ): List<X509Certificate> {
        try {
            if (chainBytes.map { Encoding.lowercaseHex(Encoding.sha256(it)) }.toSet().size != chainBytes.size) {
                reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
            }
            val factory = CertificateFactory.getInstance("X.509")
            fun parseExactDer(raw: ByteArray): X509Certificate {
                val input = ByteArrayInputStream(raw)
                val cert = factory.generateCertificate(input) as X509Certificate
                if (input.available() != 0 || !cert.encoded.contentEquals(raw)) {
                    reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
                }
                return cert
            }
            val chain = chainBytes.map(::parseExactDer)
            val root = parseExactDer(rootBytes)
            if (chain.any { it.encoded.contentEquals(root.encoded) }) {
                reject(OpenId4VpRejection.X5C_ROOT_INCLUDED)
            }
            if (chain.map { Encoding.lowercaseHex(Encoding.sha256(it.encoded)) }.toSet().size != chain.size) {
                reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
            }
            root.verify(root.publicKey)
            if (root.subjectX500Principal != root.issuerX500Principal || root.basicConstraints < 0) {
                reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
            }
            chain.zipWithNext().forEach { (child, issuer) ->
                if (child.issuerX500Principal != issuer.subjectX500Principal) reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
                child.verify(issuer.publicKey)
            }
            val last = chain.last()
            if (last.issuerX500Principal != root.subjectX500Principal) reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
            last.verify(root.publicKey)
            val leaf = chain.first()
            X509Certificates.requireP256(leaf.publicKey)
            if (leaf.basicConstraints >= 0 || leaf.keyUsage?.withIndex()?.any { (index, set) -> set != (index == 0) } != false ||
                leaf.extendedKeyUsage?.let { it != listOf(X509Certificates.READER_AUTH_EKU_OID) } != false) {
                reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
            }
            val completeChain = chain + root
            completeChain.drop(1).forEachIndexed { issuerIndex, issuer ->
                if (issuer.basicConstraints < 0 || issuer.keyUsage?.getOrNull(5) != true) {
                    reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
                }
                val subordinateNonSelfIssuedCas = completeChain.subList(1, issuerIndex + 1).count {
                    it.basicConstraints >= 0 && it.subjectX500Principal != it.issuerX500Principal
                }
                if (issuer.basicConstraints != Int.MAX_VALUE && subordinateNonSelfIssuedCas > issuer.basicConstraints) {
                    reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
                }
            }
            listOf(intervalStart, intervalEnd).forEach { endpoint ->
                val date = Date(endpoint * 1000)
                completeChain.forEach { it.checkValidity(date) }
                val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
                    isRevocationEnabled = false
                    setPolicyQualifiersRejected(true)
                    this.date = date
                }
                CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(chain), parameters)
            }
            return chain
        } catch (refusal: OpenId4VpRefusal) {
            throw refusal
        } catch (_: Exception) {
            reject(OpenId4VpRejection.X5C_CHAIN_INVALID)
        }
    }

    private fun verifyProjection(projection: SignedRelyingPartyProjection) {
        val verified = projection.signature.size == EcdsaP1363.SIGNATURE_BYTES && verifyEs256(
            projectionPayload(projection), projection.signature, projection.signerPublicKey,
        )
        if (!verified) reject(OpenId4VpRejection.PROJECTION_SIGNATURE_INVALID)
    }

    private fun projectionPayload(projection: SignedRelyingPartyProjection): ByteArray = CanonicalJson.encode(CanonicalJson.obj(
        "allowed_attributes" to JsonArray(projection.allowedAttributes.sorted().map(::JsonString)),
        "certificate_status" to JsonString(projection.certificateStatus.name),
        "domain" to JsonString("BGOW_SIGNED_RP_PROJECTION_V1"),
        "intended_use" to JsonString(projection.intendedUse),
        "leaf_der_sha256" to JsonString(projection.leafDerSha256),
        "leaf_spki_sha256" to JsonString(projection.leafSpkiSha256),
        "pid_authority_key_identifier" to JsonString(Encoding.base64Url(projection.pidAuthorityKeyIdentifier)),
        "policy_version" to JsonString(projection.policyVersion),
        "response_uri_prefix" to JsonString(projection.responseUriPrefix),
        "rp_id" to JsonString(projection.rpId),
        "service_id" to JsonString(projection.serviceId),
        "service_instance_id" to JsonString(projection.serviceInstanceId),
        "valid_from" to JsonNumber(projection.validFrom),
        "valid_until" to JsonNumber(projection.validUntil),
    ))

    private fun validPolicyProjection(projection: SignedRelyingPartyProjection): Boolean =
        projection.rpId.isNotBlank() && projection.serviceId.isNotBlank() &&
            projection.serviceInstanceId.isNotBlank() && projection.intendedUse.isNotBlank() &&
            projection.policyVersion.isNotBlank() && projection.responseUriPrefix ==
            "https://egov-login.rp.bg-open-wallet.test/oid4vp/response/" &&
            projection.allowedAttributes == claims.toSet() && projection.pidAuthorityKeyIdentifier.isNotEmpty() &&
            projection.validFrom < projection.validUntil

    private fun validateDcql(dcql: JsonObject, projection: SignedRelyingPartyProjection) {
        try {
            if (dcql.values.keys != setOf("credentials")) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            val credentials = dcql.array("credentials").values
            if (credentials.size != 1) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            val credential = credentials.single() as? JsonObject ?: reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            if (credential.values.keys != setOf("claims", "format", "id", "meta", "trusted_authorities") ||
                credential.string("format") != "dc+sd-jwt" || credential.string("id") != "pid") {
                reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            }
            val meta = credential.objectValue("meta")
            if (meta.values.keys != setOf("vct_values") || meta.array("vct_values").strings() != listOf("urn:eudi:pid:1")) {
                reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            }
            val authorities = credential.array("trusted_authorities").values
            val authority = authorities.singleOrNull() as? JsonObject ?: reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            if (authority.values.keys != setOf("type", "values") || authority.string("type") != "aki" ||
                authority.array("values").strings() != listOf(Encoding.base64Url(projection.pidAuthorityKeyIdentifier))) {
                reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
            }
            val requested = credential.array("claims").values.map { value ->
                val claim = value as? JsonObject ?: reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
                if (claim.values.keys != setOf("id", "path")) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
                val id = claim.string("id")
                if (claim.array("path").strings() != listOf(id)) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
                id
            }
            if (requested != claims || requested.toSet() != projection.allowedAttributes) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
        } catch (refusal: OpenId4VpRefusal) {
            throw refusal
        } catch (_: Exception) {
            reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
        }
    }

    private fun validateClientMetadata(metadata: JsonObject): Pair<String, ECPublicKey> {
        if (metadata.values.keys != setOf("encrypted_response_enc_values_supported", "jwks", "vp_formats_supported")) {
            reject(OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE)
        }
        val encryptions = metadata.array("encrypted_response_enc_values_supported").strings()
        if (encryptions != listOf("A256GCM", "A128GCM")) reject(OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE)
        val keys = metadata.objectValue("jwks").array("keys").values
        val key = keys.singleOrNull() as? JsonObject ?: reject(OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM)
        if (key.string("alg") != "ECDH-ES") reject(OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM)
        if (key.string("crv") != "P-256" || key.string("kty") != "EC") reject(OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE)
        if (key.values.keys != setOf("alg", "crv", "kid", "kty", "use", "x", "y") || key.string("use") != "enc") {
            reject(OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM)
        }
        val kid = key.string("kid").also { requireExactB64(it, 16, OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM) }
        val x = requireExactB64(key.string("x"), 32, OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE)
        val y = requireExactB64(key.string("y"), 32, OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE)
        val formats = metadata.objectValue("vp_formats_supported")
        val format = formats.values["dc+sd-jwt"] as? JsonObject ?: reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
        if (formats.values.keys != setOf("dc+sd-jwt") || format.values.keys != setOf("kb-jwt_alg_values", "sd-jwt_alg_values") ||
            format.array("kb-jwt_alg_values").strings() != listOf("ES256") ||
            format.array("sd-jwt_alg_values").strings() != listOf("ES256")) reject(OpenId4VpRejection.DCQL_NOT_SATISFIED)
        return kid to publicKey(x, y)
    }

    private fun publicKey(x: ByteArray, y: ByteArray): ECPublicKey = try {
        val parameters = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        }
        (KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), parameters),
        ) as ECPublicKey).also(X509Certificates::requireP256)
    } catch (_: Exception) {
        reject(OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE)
    }

    private fun requireExactB64(value: String, size: Int, reason: OpenId4VpRejection): ByteArray = try {
        Encoding.decodeBase64Url(value, "OpenID4VP value").also { if (it.size != size) reject(reason) }
    } catch (refusal: OpenId4VpRefusal) {
        throw refusal
    } catch (_: Exception) {
        reject(reason)
    }

    private fun verifyEs256(input: ByteArray, signature: ByteArray, publicKey: java.security.PublicKey): Boolean = try {
        EcdsaP1363.verify(publicKey, input, signature)
    } catch (_: Exception) {
        false
    }

    private fun JsonObject.string(key: String): String = (values[key] as? JsonString)?.value
        ?: reject(OpenId4VpRejection.JAR_UNPARSEABLE)

    private fun JsonObject.optionalNumber(key: String): Long? = (values[key] as? JsonNumber)?.value
    private fun JsonObject.array(key: String): JsonArray = values[key] as? JsonArray
        ?: reject(OpenId4VpRejection.JAR_UNPARSEABLE)
    private fun JsonObject.objectValue(key: String): JsonObject = values[key] as? JsonObject
        ?: reject(OpenId4VpRejection.JAR_UNPARSEABLE)
    private fun JsonArray.strings(): List<String> = values.map { (it as? JsonString)?.value
        ?: reject(OpenId4VpRejection.JAR_UNPARSEABLE) }

    private fun reject(reason: OpenId4VpRejection): Nothing = throw OpenId4VpRefusal(reason)
}

object OpenId4VpResponseEncryptor {
    fun encrypt(
        request: ValidatedOpenId4VpRequest,
        pidPresentation: String,
        entropy: OpenId4VpEntropy = SecureOpenId4VpEntropy,
    ): ByteArray {
        Encoding.requireVisibleAscii(pidPresentation, 1, 1_000_000, "SD-JWT presentation")
        // The response key is generated here rather than accepted from injected entropy, so key reuse is
        // impossible through the test seam: every encryption necessarily allocates a new P-256 key pair.
        val ephemeral = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val publicKey = ephemeral.public as? ECPublicKey ?: error("ephemeral response key is not EC")
        X509Certificates.requireP256(publicKey)
        val apu = entropy.bytes(16).also { require(it.size == 16) { "response APU entropy length mismatch" } }
        val iv = entropy.bytes(12).also { require(it.size == 12) { "response IV entropy length mismatch" } }
        val apv = request.nonce.toByteArray(StandardCharsets.UTF_8)
        val header = CanonicalJson.encode(CanonicalJson.obj(
            "alg" to JsonString("ECDH-ES"),
            "apu" to JsonString(Encoding.base64Url(apu)),
            "apv" to JsonString(Encoding.base64Url(apv)),
            "enc" to JsonString("A256GCM"),
            "epk" to CanonicalJson.obj(
                "crv" to JsonString("P-256"),
                "kty" to JsonString("EC"),
                "x" to JsonString(Encoding.base64Url(fixed(publicKey.w.affineX))),
                "y" to JsonString(Encoding.base64Url(fixed(publicKey.w.affineY))),
            ),
            "kid" to JsonString(request.responseKeyId),
        ))
        val protected = Encoding.base64Url(header)
        val plaintext = CanonicalJson.encode(CanonicalJson.obj(
            "state" to JsonString(request.state),
            "vp_token" to CanonicalJson.obj("pid" to JsonArray(listOf(JsonString(pidPresentation)))),
        ))
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(request.responsePublicKey, true)
            generateSecret()
        }
        val cek = concatKdf(shared, "A256GCM", apu, apv, 256)
        shared.fill(0)
        return try {
            val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
                updateAAD(protected.toByteArray(StandardCharsets.US_ASCII))
                doFinal(plaintext)
            }
            val ciphertext = encrypted.copyOfRange(0, encrypted.size - 16)
            val tag = encrypted.copyOfRange(encrypted.size - 16, encrypted.size)
            "$protected..${Encoding.base64Url(iv)}.${Encoding.base64Url(ciphertext)}.${Encoding.base64Url(tag)}"
                .toByteArray(StandardCharsets.US_ASCII)
        } finally {
            plaintext.fill(0)
            cek.fill(0)
        }
    }

    private fun concatKdf(secret: ByteArray, algorithm: String, apu: ByteArray, apv: ByteArray, bits: Int): ByteArray {
        val otherInfo = lengthPrefixed(algorithm.toByteArray(StandardCharsets.US_ASCII)) + lengthPrefixed(apu) +
            lengthPrefixed(apv) + ByteBuffer.allocate(4).putInt(bits).array()
        return Encoding.sha256(ByteBuffer.allocate(4).putInt(1).array() + secret + otherInfo).copyOf(bits / 8)
    }

    private fun lengthPrefixed(value: ByteArray): ByteArray = ByteBuffer.allocate(4).putInt(value.size).array() + value
    private fun fixed(value: BigInteger): ByteArray {
        val raw = value.toByteArray().let { if (it.size == 33 && it[0] == 0.toByte()) it.copyOfRange(1, 33) else it }
        require(raw.size <= 32) { "P-256 coordinate is too large" }
        return ByteArray(32 - raw.size) + raw
    }
}
