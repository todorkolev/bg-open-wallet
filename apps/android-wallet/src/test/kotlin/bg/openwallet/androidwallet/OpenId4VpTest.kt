package bg.openwallet.androidwallet

import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private val oid4vpCanon = CanonicalOpenId4VpProfile.load()
private val exactClaims = oid4vpCanon.claims

private data class CanonicalOpenId4VpProfile(
    val ttl: Long,
    val claims: List<String>,
    val clientIdPrefix: String,
    val clientIdFormula: String,
    val requestUriTemplate: String,
    val responseUriTemplate: String,
    val requestIdBytes: Int,
    val nonceBytes: Int,
    val stateBytes: Int,
    val requestSigningAlgorithm: String,
    val requestTyp: String,
    val audience: String,
    val responseType: String,
    val responseMode: String,
    val credentialFormat: String,
    val credentialVct: String,
    val credentialId: String,
    val trustedAuthorityType: String,
    val responseJweAlgorithm: String,
    val responseJweCurve: String,
    val responseJweEncryption: String,
    val verifierAdvertisedEncryption: List<String>,
    val walletEncryptionPreference: List<String>,
    val metadataEncryption: List<String>,
    val jwkType: String,
    val jwkUse: String,
    val jwkKidBytes: Int,
    val jwkCoordinateBytes: Int,
    val sdJwtAlgorithms: List<String>,
    val kbJwtAlgorithms: List<String>,
    val jweHeaderFields: List<String>,
    val jweApuBytes: Int,
) {
    fun requestUri(requestId: String): String = requestUriTemplate.replace("{request_id}", requestId)
    fun responseUri(requestId: String): String = responseUriTemplate.replace("{request_id}", requestId)
    val responseUriPrefix: String get() = responseUriTemplate.substringBefore("{request_id}")

    fun clientId(leafDer: ByteArray): String {
        val digestBits = Regex("SHA(\\d+)").find(clientIdFormula)?.groupValues?.get(1)
            ?: error("unsupported client_id digest formula in canon: $clientIdFormula")
        check("BASE64URL_NO_PADDING" in clientIdFormula && "EXACT_LEAF_DER" in clientIdFormula) {
            "unsupported client_id encoding formula in canon: $clientIdFormula"
        }
        val digest = java.security.MessageDigest.getInstance("SHA-$digestBits").digest(leafDer)
        return "$clientIdPrefix:${Base64.getUrlEncoder().withoutPadding().encodeToString(digest)}"
    }

    companion object {
        fun load(): CanonicalOpenId4VpProfile {
            val root = CanonYamlSection.openId4Vp()
            val credential = root.section("credential_query")
            val wire = root.section("exact_wire_contract")
            val invocation = wire.section("wallet_invocation")
            val jar = wire.section("jar")
            val metadata = wire.section("client_metadata")
            val dcql = wire.section("dcql_query")
            val directPost = wire.section("direct_post_jwt_response")
            val ttl = root.scalar("request_uri_ttl_seconds").toLong()
            val expRule = root.scalar("request_object_exp_rule")
            check(Regex("IAT_PLUS_EXACTLY_(\\d+)_SECONDS").matchEntire(expRule)?.groupValues?.get(1)?.toLong() == ttl) {
                "canonical OpenID4VP TTL and exp rule disagree"
            }
            return CanonicalOpenId4VpProfile(
                ttl = ttl,
                claims = dcql.list("claims_order"),
                clientIdPrefix = root.scalar("client_id_prefix"),
                clientIdFormula = root.scalar("client_id_formula"),
                requestUriTemplate = root.scalar("request_uri_template"),
                responseUriTemplate = jar.scalar("payload_response_uri"),
                requestIdBytes = exactByteCount(invocation.scalar("request_uri")),
                nonceBytes = exactByteCount(jar.scalar("payload_nonce")),
                stateBytes = exactByteCount(jar.scalar("payload_state")),
                requestSigningAlgorithm = root.scalar("request_object_signing_algorithm"),
                requestTyp = root.scalar("request_object_typ"),
                audience = jar.scalar("payload_aud"),
                responseType = root.scalar("response_type"),
                responseMode = root.scalar("response_mode"),
                credentialFormat = credential.scalar("format"),
                credentialVct = credential.scalar("vct"),
                credentialId = dcql.scalar("credential_query_id"),
                trustedAuthorityType = dcql.scalar("trusted_authority_type"),
                responseJweAlgorithm = root.scalar("response_jwe_algorithm"),
                responseJweCurve = root.scalar("response_jwe_ephemeral_curve"),
                responseJweEncryption = root.scalar("response_jwe_encryption"),
                verifierAdvertisedEncryption = root.list("verifier_advertised_encryption"),
                walletEncryptionPreference = root.list("wallet_supported_encryption_preference"),
                metadataEncryption = metadata.list("encrypted_response_enc_values_supported"),
                jwkType = metadata.scalar("jwk_kty"),
                jwkUse = metadata.scalar("jwk_use"),
                jwkKidBytes = exactByteCount(metadata.scalar("jwk_kid")),
                jwkCoordinateBytes = exactByteCount(metadata.scalar("jwk_x_y")),
                sdJwtAlgorithms = metadata.list("sd_jwt_alg_values"),
                kbJwtAlgorithms = metadata.list("kb_jwt_alg_values"),
                jweHeaderFields = directPost.list("jwe_protected_header_exact_fields"),
                jweApuBytes = exactByteCount(directPost.scalar("jwe_apu")),
            ).also { canon ->
                check(canon.claims == credential.list("claim_paths")) { "canonical OpenID4VP claim lists disagree" }
                check(canon.metadataEncryption == canon.walletEncryptionPreference) {
                    "canonical metadata encryption order disagrees with wallet preference"
                }
                check(canon.verifierAdvertisedEncryption.toSet() == canon.walletEncryptionPreference.toSet()) {
                    "canonical advertised and wallet-supported encryption sets disagree"
                }
                check(canon.walletEncryptionPreference.first() == canon.responseJweEncryption) {
                    "canonical active encryption is not the first wallet preference"
                }
                check(directPost.scalar("jwe_alg") == canon.responseJweAlgorithm)
                check(directPost.scalar("jwe_enc") == canon.responseJweEncryption)
            }
        }

        private fun exactByteCount(rule: String): Int =
            Regex("(\\d+)_(?:OS_CSPRNG_)?OCTETS?").find(rule)?.groupValues?.get(1)?.toInt()
                ?: error("canonical exact byte count is absent: $rule")
    }
}

private data class CanonYamlSection(private val lines: List<String>, private val indent: Int) {
    fun scalar(key: String): String {
        val prefix = " ".repeat(indent + 2) + "$key:"
        val line = lines.singleOrNull { it.startsWith(prefix) && it.takeWhile(Char::isWhitespace).length == indent + 2 }
            ?: error("canonical OpenID4VP scalar is absent or repeated: $key")
        return line.substringAfter(':').trim().removeSurrounding("\"")
    }

    fun list(key: String): List<String> {
        val block = section(key)
        return block.lines.filter { line ->
            line.takeWhile(Char::isWhitespace).length == block.indent + 2 && line.trimStart().startsWith("- ")
        }.map { it.trimStart().removePrefix("- ").trim().removeSurrounding("\"") }
            .also { check(it.isNotEmpty()) { "canonical OpenID4VP list is empty: $key" } }
    }

    fun section(key: String): CanonYamlSection {
        val childIndent = indent + 2
        val marker = " ".repeat(childIndent) + "$key:"
        val start = lines.indexOfFirst { it == marker }
        check(start >= 0) { "canonical OpenID4VP section is absent: $key" }
        val endOffset = lines.drop(start + 1).indexOfFirst { line ->
            line.isNotBlank() && line.takeWhile(Char::isWhitespace).length <= childIndent
        }
        val end = if (endOffset < 0) lines.size else start + 1 + endOffset
        return CanonYamlSection(lines.subList(start + 1, end), childIndent)
    }

    companion object {
        fun openId4Vp(): CanonYamlSection {
            val override = System.getenv("BGOW_OPENID4VP_CANON")?.let(::File)
            val file = override ?: (
                sequenceOf(File("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")) +
                    generateSequence(File(System.getProperty("user.dir")).absoluteFile) { it.parentFile }
                        .map { File(it, "baseline/test-profiles/onboarding-synthetic-v1.yaml") }
                ).firstOrNull(File::isFile)
            check(file != null && file.isFile) { "canonical OpenID4VP profile is absent" }
            val all = file.readLines()
            val marker = "  openid4vp:"
            val start = all.indexOf(marker)
            check(start >= 0) { "canonical OpenID4VP section is absent" }
            val endOffset = all.drop(start + 1).indexOfFirst { line ->
                line.isNotBlank() && line.takeWhile(Char::isWhitespace).length <= 2
            }
            val end = if (endOffset < 0) all.size else start + 1 + endOffset
            return CanonYamlSection(all.subList(start + 1, end), 2)
        }
    }
}
private val obligationReasons = mapOf(
    "AC1" to setOf(OpenId4VpRejection.JAR_ABSENT, OpenId4VpRejection.JAR_UNPARSEABLE, OpenId4VpRejection.JAR_UNSIGNED, OpenId4VpRejection.JAR_SIGNATURE_INVALID, OpenId4VpRejection.X5C_ABSENT, OpenId4VpRejection.X5C_CHAIN_INVALID, OpenId4VpRejection.X5C_ROOT_INCLUDED),
    "AC2" to setOf(OpenId4VpRejection.CLIENT_ID_DIGEST_MISMATCH),
    "AC3" to setOf(OpenId4VpRejection.PROJECTION_SIGNATURE_INVALID, OpenId4VpRejection.LEAF_DER_BINDING_MISMATCH, OpenId4VpRejection.LEAF_SPKI_BINDING_MISMATCH, OpenId4VpRejection.CERTIFICATE_POLICY_MISMATCH, OpenId4VpRejection.REQUEST_URI_MISMATCH, OpenId4VpRejection.REQUEST_PROFILE_MISMATCH, OpenId4VpRejection.CERTIFICATE_STALE, OpenId4VpRejection.CERTIFICATE_REVOKED, OpenId4VpRejection.DCQL_NOT_SATISFIED),
    "AC4" to setOf(OpenId4VpRejection.KID_PROHIBITED, OpenId4VpRejection.IAT_MISSING, OpenId4VpRejection.EXP_MISSING, OpenId4VpRejection.EXP_NOT_IAT_PLUS_300, OpenId4VpRejection.IAT_IN_FUTURE, OpenId4VpRejection.REQUEST_OBJECT_EXPIRED),
    "AC5" to setOf(OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM, OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE, OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE),
    "AC6" to emptySet(),
)

internal val openId4VpRegressions = listOf(
    rejection("BGOW-001.78 JAR absent has its own reason", 16, OpenId4VpRejection.JAR_ABSENT) { f -> f.validate(ByteArray(0)) },
    rejection("BGOW-001.78 JAR unparseable has its own reason", 16, OpenId4VpRejection.JAR_UNPARSEABLE) { f -> f.validate("not-a-JWS".toByteArray()) },
    rejection("BGOW-001.78 JAR unsigned has its own reason", 16, OpenId4VpRejection.JAR_UNSIGNED) { f -> f.validate(f.jar().toString(Charsets.US_ASCII).substringBeforeLast('.') .plus('.').toByteArray()) },
    rejection("BGOW-001.78 JAR wrong leaf signature has its own reason", 16, OpenId4VpRejection.JAR_SIGNATURE_INVALID) { f -> f.validate(f.jar(signingKey = testP256())) },
    rejection("BGOW-001.78 x5c absence has its own reason", 16, OpenId4VpRejection.X5C_ABSENT) { f -> f.validate(f.jar(header = { it["x5c"] = emptyList<String>() })) },
    rejection("BGOW-001.78 x5c order and adjacency have their own reason", 16, OpenId4VpRejection.X5C_CHAIN_INVALID) { f -> f.validate(f.jar(), f.trust(acceptedRoot = f.unrelatedRootDER())) },
    rejection("BGOW-001.78 x5c root inclusion has its own reason", 16, OpenId4VpRejection.X5C_ROOT_INCLUDED) { f -> f.validate(f.jar(header = { it["x5c"] = listOf(f.leafDER.base64(), f.rootDER.base64()) })) },
    rejection("BGOW-001.78 x509_hash kid prohibition has its own reason", 19, OpenId4VpRejection.KID_PROHIBITED) { f -> f.validate(f.jar(header = { it["kid"] = "forbidden" })) },
    rejection("BGOW-001.78 x509_hash client digest has its own reason", 17, OpenId4VpRejection.CLIENT_ID_DIGEST_MISMATCH) { f -> f.validate(f.jar(payload = { it["client_id"] = "${oid4vpCanon.clientIdPrefix}:${b64(ByteArray(32) { 7 })}" })) },
    rejection("BGOW-001.78 signed projection signature has its own reason", 18, OpenId4VpRejection.PROJECTION_SIGNATURE_INVALID) { f -> f.validate(f.jar(), f.trust(signatureCorrupt = true)) },
    rejection("BGOW-001.78 leaf DER projection binding has its own reason", 18, OpenId4VpRejection.LEAF_DER_BINDING_MISMATCH) { f -> f.validate(f.jar(), f.trust(leafDerDigest = "00".repeat(32))) },
    rejection("BGOW-001.78 leaf SPKI projection binding has its own reason", 18, OpenId4VpRejection.LEAF_SPKI_BINDING_MISMATCH) { f -> f.validate(f.jar(), f.trust(leafSpkiDigest = "11".repeat(32))) },
    rejection("BGOW-001.78 certificate policy binding has its own reason", 18, OpenId4VpRejection.CERTIFICATE_POLICY_MISMATCH) { f -> f.validate(f.jar(), f.trust(intendedUse = "")) },
    rejection("BGOW-001.78 request URI binding has its own reason", 18, OpenId4VpRejection.REQUEST_URI_MISMATCH) { f -> f.validate(f.jar(), requestUri = "https://attacker.test/oid4vp/request/${f.requestId}") },
    rejection("BGOW-001.78 request profile binding has its own reason", 18, OpenId4VpRejection.REQUEST_PROFILE_MISMATCH) { f -> f.validate(f.jar(payload = { it["aud"] = "attacker" })) },
    rejection("BGOW-001.78 stale certificate projection has its own reason", 18, OpenId4VpRejection.CERTIFICATE_STALE) { f -> f.validate(f.jar(), f.trust(validUntil = f.now)) },
    rejection("BGOW-001.78 revoked certificate has its own reason", 18, OpenId4VpRejection.CERTIFICATE_REVOKED) { f -> f.validate(f.jar(), f.trust(status = AccessCertificateStatus.REVOKED)) },
    rejection("BGOW-001.78 missing iat has its own reason", 19, OpenId4VpRejection.IAT_MISSING) { f -> f.validate(f.jar(payload = { it.remove("iat") })) },
    rejection("BGOW-001.78 missing exp has its own reason", 19, OpenId4VpRejection.EXP_MISSING) { f -> f.validate(f.jar(payload = { it.remove("exp") })) },
    Regression("BGOW-001.78 exp not exactly iat plus 300 has its own reason and independent canon oracle", 19) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.EXP_NOT_IAT_PLUS_300) {
            fixture.validate(fixture.jar(payload = { it["exp"] = (it["iat"] as Long) + oid4vpCanon.ttl + 1 }))
        }
    },
    rejection("BGOW-001.78 future iat has its own reason", 19, OpenId4VpRejection.IAT_IN_FUTURE) { f -> f.validate(f.jar(payload = { it["iat"] = f.now + 1; it["exp"] = f.now + 1 + oid4vpCanon.ttl })) },
    rejection("BGOW-001.78 expired request object has its own reason", 19, OpenId4VpRejection.REQUEST_OBJECT_EXPIRED) { f -> f.validate(f.jar(payload = { it["iat"] = f.now - oid4vpCanon.ttl; it["exp"] = f.now })) },
    Regression("BGOW-001.78 trust-anchor path length rejects a fully rebound subordinate CA chain", 16) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validateBound(adversarialPath(fixture.now, rootPathLength = 0, includeIntermediate = true))
        }
    },
    Regression("BGOW-001.78 reader-auth EKU must come from the parsed EKU extension", 16) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validateBound(adversarialPath(
                fixture.now,
                leafExtendedKeyUsages = listOf("1.3.6.1.5.5.7.3.1"),
                includeReaderAuthOIDDecoy = true,
            ))
        }
    },
    Regression("BGOW-001.78 every certificate covers the complete request interval", 16) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validateBound(adversarialPath(fixture.now, leafValidUntil = fixture.now + 60))
        }
    },
    Regression("BGOW-001.78 certificate policy processing rejects an unsatisfied explicit policy", 16) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validateBound(adversarialPath(
                fixture.now,
                includeIntermediate = true,
                intermediateRequiresExplicitPolicy = true,
            ))
        }
    },
    Regression("MOB-01 x5c rejects trailing-byte root smuggling and trailing-byte duplicate certs", 16) {
        val fixture = OpenId4VpFixture()
        // Trailing-byte root smuggling: [leaf, root || 0x00] must be rejected, not silently parsed as valid.
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validate(fixture.jar(header = {
                it["x5c"] = listOf(fixture.leafDER.base64(), (fixture.rootDER + byteArrayOf(0x00)).base64())
            }))
        }
        // Trailing-byte duplicate leaf smuggling: [leaf, leaf || 0x00] must be rejected.
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validate(fixture.jar(header = {
                it["x5c"] = listOf(fixture.leafDER.base64(), (fixture.leafDER + byteArrayOf(0x00)).base64())
            }))
        }
        // Trailing-byte duplicate intermediate smuggling: [leaf, intermediate, intermediate || 0x00].
        val withIntermediate = adversarialPath(fixture.now, includeIntermediate = true)
        val smuggledIntermediate = withIntermediate.copy(
            chain = withIntermediate.chain + listOf(withIntermediate.chain.last() + byteArrayOf(0x00)),
        )
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validateBound(smuggledIntermediate)
        }
        // Trailing-byte acceptedRootDer must also be rejected.
        expectOid4vp(OpenId4VpRejection.X5C_CHAIN_INVALID) {
            fixture.validate(fixture.jar(), fixture.trust(acceptedRoot = fixture.rootDER + byteArrayOf(0x00)))
        }
    },
    rejection("BGOW-001.78 DCQL mismatch has its own reason", 18, OpenId4VpRejection.DCQL_NOT_SATISFIED) { f -> f.validate(f.jar(payload = { p -> credential(p)["format"] = "mso_mdoc" })) },
    rejection("BGOW-001.78 DCQL claim order has its own reason", 18, OpenId4VpRejection.DCQL_NOT_SATISFIED) { f ->
        f.validate(f.jar(payload = { p ->
            credential(p)["claims"] = exactClaims.reversed().map { mutableMapOf<String, Any>("id" to it, "path" to listOf(it)) }
        }))
    },
    rejection("BGOW-001.78 DCQL exact claim set has its own reason", 18, OpenId4VpRejection.DCQL_NOT_SATISFIED) { f ->
        f.validate(f.jar(payload = { p ->
            credential(p)["claims"] = exactClaims.dropLast(1).map { mutableMapOf<String, Any>("id" to it, "path" to listOf(it)) }
        }))
    },
    rejection("BGOW-001.78 unsupported response algorithm has its own reason", 20, OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM) { f -> f.validate(f.jar(payload = { p -> responseKey(p)["alg"] = "ECDH-1PU" })) },
    rejection("BGOW-001.78 unsupported response curve has its own reason", 20, OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE) { f -> f.validate(f.jar(payload = { p -> responseKey(p)["crv"] = "P-384" })) },
    Regression("BGOW-001.78 response encryption downgrade and outside-advertised values have their own reason", 20) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE) {
            fixture.validate(fixture.jar(payload = { p -> metadata(p)["encrypted_response_enc_values_supported"] = listOf(oid4vpCanon.walletEncryptionPreference.last()) }))
        }
        expectOid4vp(OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE) {
            fixture.validate(fixture.jar(payload = { p -> metadata(p)["encrypted_response_enc_values_supported"] = oid4vpCanon.metadataEncryption + "OUTSIDE_ADVERTISED_SET" }))
        }
    },
    Regression("BGOW-001.78 public path accepts canon and emits fresh decryptable ECDH-ES P-256 A256GCM", 20) {
        val first = OpenId4VpFixture()
        val request = first.validate(first.jar())
        val response = OpenId4VpResponseEncryptor.encrypt(request, "issuer~disclosure~kb-jwt", FixedEntropy(40))
        check(first.decrypt(response) == mapOf("state" to first.state, oid4vpCanon.credentialId to "issuer~disclosure~kb-jwt"))
        val header = oracleParse(response.toString(Charsets.US_ASCII).substringBefore('.').b64decode()) as Map<*, *>
        check(header.keys == oid4vpCanon.jweHeaderFields.toSet())
        check(header["alg"] == oid4vpCanon.responseJweAlgorithm && header["enc"] == oid4vpCanon.responseJweEncryption)
        check((header["epk"] as Map<*, *>)["crv"] == oid4vpCanon.responseJweCurve)
        check((header["apu"] as String).b64decode().size == oid4vpCanon.jweApuBytes)
        val second = OpenId4VpFixture()
        val another = OpenId4VpResponseEncryptor.encrypt(second.validate(second.jar()), "issuer~disclosure~kb-jwt", FixedEntropy(40))
        check(response.toString(Charsets.US_ASCII).substringBefore('.') != another.toString(Charsets.US_ASCII).substringBefore('.'))
    },
    Regression("BGOW-001.78 obligation map covers every reason and rejection oracle cannot discard failures", 21) {
        check(obligationReasons.keys == setOf("AC1", "AC2", "AC3", "AC4", "AC5", "AC6"))
        val mapped = obligationReasons.values.flatten()
        check(mapped.size == mapped.toSet().size && mapped.toSet() == OpenId4VpRejection.entries.toSet())
        check(runCatching { expectOid4vp(OpenId4VpRejection.JAR_ABSENT) {} }.isFailure)
        check(runCatching {
            expectOid4vp(OpenId4VpRejection.JAR_ABSENT) { throw OpenId4VpRefusal(OpenId4VpRejection.JAR_UNSIGNED) }
        }.isFailure)
    },
)

private fun rejection(name: String, acceptance: Int, reason: OpenId4VpRejection, body: (OpenId4VpFixture) -> Unit) =
    Regression(name, acceptance) {
        val fixture = OpenId4VpFixture()
        expectOid4vp(reason) { body(fixture) }
    }

internal class OpenId4VpFixture {
    val now = System.currentTimeMillis() / 1000
    val requestId = b64(ByteArray(oid4vpCanon.requestIdBytes) { (it + 1).toByte() })
    val requestURI = oid4vpCanon.requestUri(requestId)
    val responseURI = oid4vpCanon.responseUri(requestId)
    val nonce = b64(ByteArray(oid4vpCanon.nonceBytes) { (it + 33).toByte() })
    val state = b64(ByteArray(oid4vpCanon.stateBytes) { (it + 65).toByte() })
    private val signingKey = testP256()
    private val chain = X509Certificates.issue(signingKey.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val leafDER = chain.leafDer
    val rootDER = chain.rootDer
    private val responseKey = testP256()
    private val projectionKey = testP256()
    val clientID = oid4vpCanon.clientId(leafDER)
    private val aki = ByteArray(20) { (it + 91).toByte() }

    fun validate(
        jar: ByteArray,
        trust: OpenId4VpTrust = trust(),
        requestUri: String = requestURI,
        invocationClientId: String = clientID,
    ): ValidatedOpenId4VpRequest = OpenId4VpRequestValidator.validate(requestUri, invocationClientId, jar, trust, now)

    fun validateBound(path: AdversarialCertificatePath): ValidatedOpenId4VpRequest {
        val boundClientId = oid4vpCanon.clientId(path.chain.first())
        val jar = jar(
            header = { it["x5c"] = path.chain.map(ByteArray::base64) },
            payload = { it["client_id"] = boundClientId },
            signingKey = path.leafKey,
        )
        val boundTrust = trust(
            leafDerDigest = hexDigest(path.chain.first()),
            leafSpkiDigest = hexDigest(path.leafKey.public.encoded),
            acceptedRoot = path.root,
        )
        return validate(jar, boundTrust, invocationClientId = boundClientId)
    }

    fun jar(
        header: (MutableMap<String, Any>) -> Unit = {},
        payload: (MutableMap<String, Any>) -> Unit = {},
        signingKey: KeyPair = this.signingKey,
    ): ByteArray {
        val headerValue = mutableMapOf<String, Any>("alg" to oid4vpCanon.requestSigningAlgorithm, "typ" to oid4vpCanon.requestTyp, "x5c" to listOf(leafDER.base64()))
        header(headerValue)
        val payloadValue = payloadValue()
        payload(payloadValue)
        val encodedHeader = b64(oracleJson(headerValue))
        val encodedPayload = b64(oracleJson(payloadValue))
        val input = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(signingKey.private); update(input); sign() }
        return "$encodedHeader.$encodedPayload.${b64(signature)}".toByteArray(StandardCharsets.US_ASCII)
    }

    fun trust(
        leafDerDigest: String = hexDigest(leafDER),
        leafSpkiDigest: String = hexDigest(signingKey.public.encoded),
        intendedUse: String = "online identity authentication",
        validUntil: Long = now + 600,
        status: AccessCertificateStatus = AccessCertificateStatus.CURRENT,
        signatureCorrupt: Boolean = false,
        acceptedRoot: ByteArray = rootDER,
    ): OpenId4VpTrust {
        val fields = projectionFields(leafDerDigest, leafSpkiDigest, intendedUse, validUntil, status)
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(projectionKey.private); update(oracleJson(fields)); sign()
        }.also { if (signatureCorrupt) it[0] = (it[0].toInt() xor 1).toByte() }
        return OpenId4VpTrust(acceptedRoot, SignedRelyingPartyProjection(
            "rp-syn-egov-login", "egov-login", "egov-login-primary", intendedUse, "rp-policy-v1",
            oid4vpCanon.responseUriPrefix, exactClaims.toSet(), aki,
            leafDerDigest, leafSpkiDigest, now - 60, validUntil, status, projectionKey.public, signature,
        ))
    }

    fun unrelatedRootDER(): ByteArray = X509Certificates.issue(
        testP256().public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH),
    ).rootDer

    fun decrypt(compact: ByteArray): Map<String, String> {
        val parts = compact.toString(Charsets.US_ASCII).split('.')
        check(parts.size == 5 && parts[1].isEmpty())
        val header = oracleParse(parts[0].b64decode()) as Map<*, *>
        val epk = header["epk"] as Map<*, *>
        val peer = p256Public((epk["x"] as String).b64decode(), (epk["y"] as String).b64decode())
        val shared = KeyAgreement.getInstance("ECDH").run { init(responseKey.private); doPhase(peer, true); generateSecret() }
        val apu = (header["apu"] as String).b64decode()
        val apv = (header["apv"] as String).b64decode()
        val cek = concatKdf(shared, apu, apv)
        val plaintext = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, parts[2].b64decode()))
            updateAAD(parts[0].toByteArray()); doFinal(parts[3].b64decode() + parts[4].b64decode())
        }
        val value = oracleParse(plaintext) as Map<*, *>
        return mapOf("state" to value["state"] as String, oid4vpCanon.credentialId to (((value["vp_token"] as Map<*, *>)[oid4vpCanon.credentialId] as List<*>).single() as String))
    }

    private fun payloadValue(): MutableMap<String, Any> {
        val pub = responseKey.public as ECPublicKey
        fun fixed(v: BigInteger): ByteArray = v.toByteArray().let { raw ->
            val unsigned = if (raw.size == oid4vpCanon.jwkCoordinateBytes + 1) raw.copyOfRange(1, raw.size) else raw
            ByteArray(oid4vpCanon.jwkCoordinateBytes - unsigned.size) + unsigned
        }
        val key = mutableMapOf<String, Any>("alg" to oid4vpCanon.responseJweAlgorithm, "crv" to oid4vpCanon.responseJweCurve, "kid" to b64(ByteArray(oid4vpCanon.jwkKidBytes) { (it + 3).toByte() }), "kty" to oid4vpCanon.jwkType, "use" to oid4vpCanon.jwkUse, "x" to b64(fixed(pub.w.affineX)), "y" to b64(fixed(pub.w.affineY)))
        val clientMetadata = mutableMapOf<String, Any>("encrypted_response_enc_values_supported" to oid4vpCanon.metadataEncryption, "jwks" to mutableMapOf("keys" to listOf(key)), "vp_formats_supported" to mutableMapOf(oid4vpCanon.credentialFormat to mutableMapOf("kb-jwt_alg_values" to oid4vpCanon.kbJwtAlgorithms, "sd-jwt_alg_values" to oid4vpCanon.sdJwtAlgorithms)))
        val claimRows = exactClaims.map { mutableMapOf<String, Any>("id" to it, "path" to listOf(it)) }
        val credential = mutableMapOf<String, Any>("claims" to claimRows, "format" to oid4vpCanon.credentialFormat, "id" to oid4vpCanon.credentialId, "meta" to mutableMapOf("vct_values" to listOf(oid4vpCanon.credentialVct)), "trusted_authorities" to listOf(mutableMapOf("type" to oid4vpCanon.trustedAuthorityType, "values" to listOf(b64(aki)))))
        val issuedAt = now - 1
        return mutableMapOf("aud" to oid4vpCanon.audience, "client_id" to clientID, "client_metadata" to clientMetadata, "dcql_query" to mutableMapOf("credentials" to listOf(credential)), "exp" to issuedAt + oid4vpCanon.ttl, "iat" to issuedAt, "nonce" to nonce, "response_mode" to oid4vpCanon.responseMode, "response_type" to oid4vpCanon.responseType, "response_uri" to responseURI, "state" to state)
    }

    private fun projectionFields(leafDer: String, leafSpki: String, intendedUse: String, validUntil: Long, status: AccessCertificateStatus) = mutableMapOf<String, Any>("allowed_attributes" to exactClaims.sorted(), "certificate_status" to status.name, "domain" to "BGOW_SIGNED_RP_PROJECTION_V1", "intended_use" to intendedUse, "leaf_der_sha256" to leafDer, "leaf_spki_sha256" to leafSpki, "pid_authority_key_identifier" to b64(aki), "policy_version" to "rp-policy-v1", "response_uri_prefix" to oid4vpCanon.responseUriPrefix, "rp_id" to "rp-syn-egov-login", "service_id" to "egov-login", "service_instance_id" to "egov-login-primary", "valid_from" to now - 60, "valid_until" to validUntil)
}

internal data class AdversarialCertificatePath(
    val leafKey: KeyPair,
    val chain: List<ByteArray>,
    val root: ByteArray,
)

private fun adversarialPath(
    now: Long,
    rootPathLength: Int? = null,
    includeIntermediate: Boolean = false,
    intermediateRequiresExplicitPolicy: Boolean = false,
    leafExtendedKeyUsages: List<String> = listOf(X509Certificates.READER_AUTH_EKU_OID),
    includeReaderAuthOIDDecoy: Boolean = false,
    leafValidUntil: Long = now + 3_600,
): AdversarialCertificatePath {
    val rootKey = testP256()
    val intermediateKey = testP256()
    val leafKey = testP256()
    val rootName = testCertificateName("adversarial-root")
    val intermediateName = testCertificateName("adversarial-intermediate")
    val leafName = testCertificateName("adversarial-leaf")
    val notBefore = Instant.ofEpochSecond(now - 60)
    val notAfter = Instant.ofEpochSecond(now + 3_600)
    val rootConstraints = mutableListOf(DerEncoding.boolean(true)).apply {
        rootPathLength?.let { add(DerEncoding.integer(BigInteger.valueOf(it.toLong()))) }
    }
    val root = testCertificate(
        rootKey.public, rootKey.private, rootName, rootName, BigInteger.ONE, notBefore, notAfter,
        listOf(
            testExtension("2.5.29.19", true, DerEncoding.sequence(*rootConstraints.toTypedArray())),
            testExtension("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x04), 2)),
        ),
    )
    val issuerName: ByteArray
    val issuerKey: PrivateKey
    val chain = mutableListOf<ByteArray>()
    if (includeIntermediate) {
        val intermediateExtensions = mutableListOf(
            testExtension("2.5.29.19", true, DerEncoding.sequence(DerEncoding.boolean(true))),
            testExtension("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x04), 2)),
        )
        if (intermediateRequiresExplicitPolicy) {
            intermediateExtensions += testExtension(
                "2.5.29.36",
                true,
                DerEncoding.sequence(DerEncoding.value(0x80, byteArrayOf(0))),
            )
        }
        val intermediate = testCertificate(
            intermediateKey.public, rootKey.private, rootName, intermediateName, BigInteger.TWO,
            notBefore, notAfter, intermediateExtensions,
        )
        issuerName = intermediateName
        issuerKey = intermediateKey.private
        chain += intermediate
    } else {
        issuerName = rootName
        issuerKey = rootKey.private
    }
    val leafExtensions = mutableListOf(
        testExtension("2.5.29.19", true, DerEncoding.sequence()),
        testExtension("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7)),
        testExtension(
            "2.5.29.37",
            false,
            DerEncoding.sequence(*leafExtendedKeyUsages.map(DerEncoding::oid).toTypedArray()),
        ),
    )
    if (includeReaderAuthOIDDecoy) {
        leafExtensions += testExtension(
            "1.3.6.1.4.1.55555.1",
            false,
            DerEncoding.sequence(DerEncoding.oid(X509Certificates.READER_AUTH_EKU_OID)),
        )
    }
    val leaf = testCertificate(
        leafKey.public, issuerKey, issuerName, leafName, BigInteger.valueOf(3), notBefore,
        Instant.ofEpochSecond(leafValidUntil), leafExtensions,
    )
    return AdversarialCertificatePath(leafKey, listOf(leaf) + chain, root)
}

private fun testCertificate(
    publicKey: PublicKey,
    signingKey: PrivateKey,
    issuer: ByteArray,
    subject: ByteArray,
    serial: BigInteger,
    notBefore: Instant,
    notAfter: Instant,
    extensions: List<ByteArray>,
): ByteArray {
    val algorithm = DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID))
    val tbs = DerEncoding.sequence(
        DerEncoding.context(0, DerEncoding.integer(BigInteger.TWO)),
        DerEncoding.integer(serial),
        algorithm,
        issuer,
        DerEncoding.sequence(DerEncoding.utcTime(notBefore), DerEncoding.utcTime(notAfter)),
        subject,
        publicKey.encoded,
        DerEncoding.context(3, DerEncoding.sequence(*extensions.toTypedArray())),
    )
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(signingKey)
        update(tbs)
        sign()
    }
    return DerEncoding.sequence(tbs, algorithm, DerEncoding.bitString(signature))
}

private fun testExtension(oid: String, critical: Boolean, inner: ByteArray): ByteArray = DerEncoding.sequence(
    DerEncoding.oid(oid),
    *if (critical) arrayOf(DerEncoding.boolean(true), DerEncoding.octetString(inner))
    else arrayOf(DerEncoding.octetString(inner)),
)

private fun testCertificateName(commonName: String): ByteArray = DerEncoding.sequence(
    DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(commonName))),
)

private class FixedEntropy(private var seed: Int) : OpenId4VpEntropy {
    override fun bytes(size: Int): ByteArray = ByteArray(size) { (seed++).toByte() }
}

@Suppress("UNCHECKED_CAST") private fun metadata(payload: MutableMap<String, Any>) = payload["client_metadata"] as MutableMap<String, Any>
@Suppress("UNCHECKED_CAST") private fun responseKey(payload: MutableMap<String, Any>) = (((metadata(payload)["jwks"] as MutableMap<String, Any>)["keys"] as List<*>)[0] as MutableMap<String, Any>)
@Suppress("UNCHECKED_CAST") private fun credential(payload: MutableMap<String, Any>) = ((((payload["dcql_query"] as MutableMap<String, Any>)["credentials"] as List<*>)[0]) as MutableMap<String, Any>)
private fun expectOid4vp(reason: OpenId4VpRejection, body: () -> Unit) { val error = runCatching(body).exceptionOrNull(); check(error is OpenId4VpRefusal && error.reason == reason) { "expected $reason, got $error" } }
private fun testP256(): KeyPair = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
private fun b64(value: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(value)
private fun ByteArray.base64() = Base64.getEncoder().encodeToString(this)
private fun String.b64decode() = Base64.getUrlDecoder().decode(this)
private fun hexDigest(value: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(value).joinToString("") { "%02x".format(it) }
private fun p256Public(x: ByteArray, y: ByteArray) = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.ECPublicKeySpec(java.security.spec.ECPoint(BigInteger(1, x), BigInteger(1, y)), java.security.AlgorithmParameters.getInstance("EC").run { init(ECGenParameterSpec("secp256r1")); getParameterSpec(java.security.spec.ECParameterSpec::class.java) }))
private fun concatKdf(secret: ByteArray, apu: ByteArray, apv: ByteArray): ByteArray {
    fun lengthPrefixed(value: ByteArray) = ByteBuffer.allocate(4).putInt(value.size).array() + value
    val keyBits = Regex("A(\\d+)GCM").matchEntire(oid4vpCanon.responseJweEncryption)?.groupValues?.get(1)?.toInt()
        ?: error("unsupported canonical content encryption: ${oid4vpCanon.responseJweEncryption}")
    val input = ByteBuffer.allocate(4).putInt(1).array() + secret +
        lengthPrefixed(oid4vpCanon.responseJweEncryption.toByteArray()) + lengthPrefixed(apu) + lengthPrefixed(apv) +
        ByteBuffer.allocate(4).putInt(keyBits).array()
    return java.security.MessageDigest.getInstance("SHA-256").digest(input)
}

private fun oracleJson(value: Any): ByteArray = oracleRender(value).toByteArray(StandardCharsets.UTF_8)
private fun oracleRender(value: Any): String = when (value) {
    is String -> "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    is Number -> value.toString()
    is List<*> -> value.joinToString(",", "[", "]") { oracleRender(requireNotNull(it)) }
    is Map<*, *> -> value.entries.sortedBy { it.key as String }.joinToString(",", "{", "}") { oracleRender(it.key as String) + ":" + oracleRender(requireNotNull(it.value)) }
    else -> error("unsupported oracle value")
}

private fun oracleParse(bytes: ByteArray): Any = requireNotNull(CanonicalJson.parseCanonical(bytes, "test oracle").toOracle())
private fun JsonValue.toOracle(): Any? = when (this) {
    is JsonString -> value
    is JsonNumber -> value
    is JsonBoolean -> value
    JsonNull -> null
    is JsonResponseNumber -> error("unexpected response number")
    is JsonCredential -> error("unexpected migration credential")
    is JsonArray -> values.map { it.toOracle() }
    is JsonObject -> values.mapValues { it.value.toOracle() }
}
