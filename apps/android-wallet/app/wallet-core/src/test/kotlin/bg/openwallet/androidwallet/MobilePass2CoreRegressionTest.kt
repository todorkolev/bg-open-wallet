package bg.openwallet.androidwallet

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class MobilePass2CoreRegressionTest {
    private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    private fun b64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun b64Std(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    private fun sha256Hex(bytes: ByteArray): String = Encoding.lowercaseHex(Encoding.sha256(bytes))

    private fun buildJar(
        signingKey: KeyPair,
        x5c: List<ByteArray>,
        leafDer: ByteArray,
        responseKey: KeyPair,
        aki: ByteArray,
        requestId: String,
        now: Long,
    ): ByteArray {
        val claims = listOf("family_name", "given_name", "personal_administrative_number")
        val pub = responseKey.public as ECPublicKey
        fun fixed(v: BigInteger): ByteArray = v.toByteArray().let { raw ->
            val unsigned = if (raw.size == 33) raw.copyOfRange(1, raw.size) else raw
            ByteArray(32 - unsigned.size) + unsigned
        }
        val header = CanonicalJson.encode(
            CanonicalJson.obj(
                "alg" to JsonString("ES256"),
                "typ" to JsonString("oauth-authz-req+jwt"),
                "x5c" to JsonArray(x5c.map { JsonString(b64Std(it)) }),
            ),
        )
        val jwk = CanonicalJson.obj(
            "alg" to JsonString("ECDH-ES"),
            "crv" to JsonString("P-256"),
            "kid" to JsonString(b64Url(ByteArray(16) { (it + 3).toByte() })),
            "kty" to JsonString("EC"),
            "use" to JsonString("enc"),
            "x" to JsonString(b64Url(fixed(pub.w.affineX))),
            "y" to JsonString(b64Url(fixed(pub.w.affineY))),
        )
        val metadata = CanonicalJson.obj(
            "encrypted_response_enc_values_supported" to JsonArray(listOf(JsonString("A256GCM"), JsonString("A128GCM"))),
            "jwks" to CanonicalJson.obj("keys" to JsonArray(listOf(jwk))),
            "vp_formats_supported" to CanonicalJson.obj(
                "dc+sd-jwt" to CanonicalJson.obj(
                    "kb-jwt_alg_values" to JsonArray(listOf(JsonString("ES256"))),
                    "sd-jwt_alg_values" to JsonArray(listOf(JsonString("ES256"))),
                ),
            ),
        )
        val credential = CanonicalJson.obj(
            "claims" to JsonArray(claims.map { CanonicalJson.obj("id" to JsonString(it), "path" to JsonArray(listOf(JsonString(it)))) }),
            "format" to JsonString("dc+sd-jwt"),
            "id" to JsonString("pid"),
            "meta" to CanonicalJson.obj("vct_values" to JsonArray(listOf(JsonString("urn:eudi:pid:1")))),
            "trusted_authorities" to JsonArray(
                listOf(CanonicalJson.obj("type" to JsonString("aki"), "values" to JsonArray(listOf(JsonString(b64Url(aki)))))),
            ),
        )
        val iat = now - 1
        val clientId = "x509_hash:${b64Url(Encoding.sha256(leafDer))}"
        val payload = CanonicalJson.encode(
            CanonicalJson.obj(
                "aud" to JsonString("https://self-issued.me/v2"),
                "client_id" to JsonString(clientId),
                "client_metadata" to metadata,
                "dcql_query" to CanonicalJson.obj("credentials" to JsonArray(listOf(credential))),
                "exp" to JsonNumber(iat + 300),
                "iat" to JsonNumber(iat),
                "nonce" to JsonString(b64Url(ByteArray(32) { (it + 33).toByte() })),
                "response_mode" to JsonString("direct_post.jwt"),
                "response_type" to JsonString("vp_token"),
                "response_uri" to JsonString("https://egov-login.rp.bg-open-wallet.test/oid4vp/response/$requestId"),
                "state" to JsonString(b64Url(ByteArray(32) { (it + 65).toByte() })),
            ),
        )
        val h = b64Url(header)
        val p = b64Url(payload)
        val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(signingKey.private)
            update("$h.$p".toByteArray(StandardCharsets.US_ASCII))
            sign()
        }
        return "$h.$p.${b64Url(sig)}".toByteArray(StandardCharsets.US_ASCII)
    }

    private fun buildTrust(
        leafDer: ByteArray,
        leafSpki: ByteArray,
        acceptedRoot: ByteArray,
        aki: ByteArray,
        now: Long,
    ): OpenId4VpTrust {
        val projectionKey = p256()
        val claims = listOf("family_name", "given_name", "personal_administrative_number")
        val fields = CanonicalJson.encode(
            CanonicalJson.obj(
                "allowed_attributes" to JsonArray(claims.sorted().map(::JsonString)),
                "certificate_status" to JsonString("CURRENT"),
                "domain" to JsonString("BGOW_SIGNED_RP_PROJECTION_V1"),
                "intended_use" to JsonString("online identity authentication"),
                "leaf_der_sha256" to JsonString(sha256Hex(leafDer)),
                "leaf_spki_sha256" to JsonString(sha256Hex(leafSpki)),
                "pid_authority_key_identifier" to JsonString(b64Url(aki)),
                "policy_version" to JsonString("rp-policy-v1"),
                "response_uri_prefix" to JsonString("https://egov-login.rp.bg-open-wallet.test/oid4vp/response/"),
                "rp_id" to JsonString("rp-syn-egov-login"),
                "service_id" to JsonString("egov-login"),
                "service_instance_id" to JsonString("egov-login-primary"),
                "valid_from" to JsonNumber(now - 60),
                "valid_until" to JsonNumber(now + 600),
            ),
        )
        val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(projectionKey.private)
            update(fields)
            sign()
        }
        return OpenId4VpTrust(
            acceptedRoot,
            SignedRelyingPartyProjection(
                "rp-syn-egov-login", "egov-login", "egov-login-primary", "online identity authentication", "rp-policy-v1",
                "https://egov-login.rp.bg-open-wallet.test/oid4vp/response/", claims.toSet(), aki,
                sha256Hex(leafDer), sha256Hex(leafSpki), now - 60, now + 600,
                AccessCertificateStatus.CURRENT, projectionKey.public, sig,
            ),
        )
    }

    @Test
    fun mob01RejectsTrailingByteRootAndDuplicateCertSmuggling() {
        val now = System.currentTimeMillis() / 1000
        val signingKey = p256()
        val responseKey = p256()
        val chain = X509Certificates.issue(signingKey.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
        val aki = ByteArray(20) { (it + 91).toByte() }
        val requestId = b64Url(ByteArray(32) { (it + 1).toByte() })
        val requestUri = "https://egov-login.rp.bg-open-wallet.test/oid4vp/request/$requestId"
        val clientId = "x509_hash:${b64Url(Encoding.sha256(chain.leafDer))}"
        val trust = buildTrust(chain.leafDer, signingKey.public.encoded, chain.rootDer, aki, now)

        // Baseline valid request succeeds.
        val validJar = buildJar(signingKey, listOf(chain.leafDer), chain.leafDer, responseKey, aki, requestId, now)
        OpenId4VpRequestValidator.validate(requestUri, clientId, validJar, trust, now)

        // Trailing-byte root smuggling: [leaf, root + 0x00] -> X5C_CHAIN_INVALID.
        val smuggledRootJar = buildJar(
            signingKey, listOf(chain.leafDer, chain.rootDer + byteArrayOf(0x00)), chain.leafDer, responseKey, aki, requestId, now,
        )
        assertEquals(
            OpenId4VpRejection.X5C_CHAIN_INVALID,
            assertThrows(OpenId4VpRefusal::class.java) {
                OpenId4VpRequestValidator.validate(requestUri, clientId, smuggledRootJar, trust, now)
            }.reason,
        )

        // Trailing-byte duplicate cert smuggling: [leaf, leaf + 0x00] -> X5C_CHAIN_INVALID.
        val smuggledDupJar = buildJar(
            signingKey, listOf(chain.leafDer, chain.leafDer + byteArrayOf(0x00)), chain.leafDer, responseKey, aki, requestId, now,
        )
        assertEquals(
            OpenId4VpRejection.X5C_CHAIN_INVALID,
            assertThrows(OpenId4VpRefusal::class.java) {
                OpenId4VpRequestValidator.validate(requestUri, clientId, smuggledDupJar, trust, now)
            }.reason,
        )

        // Exact root included -> X5C_ROOT_INCLUDED.
        val exactRootJar = buildJar(
            signingKey, listOf(chain.leafDer, chain.rootDer), chain.leafDer, responseKey, aki, requestId, now,
        )
        assertEquals(
            OpenId4VpRejection.X5C_ROOT_INCLUDED,
            assertThrows(OpenId4VpRefusal::class.java) {
                OpenId4VpRequestValidator.validate(requestUri, clientId, exactRootJar, trust, now)
            }.reason,
        )

        // Trailing-byte acceptedRootDer -> X5C_CHAIN_INVALID.
        val badRootTrust = buildTrust(chain.leafDer, signingKey.public.encoded, chain.rootDer + byteArrayOf(0x00), aki, now)
        assertEquals(
            OpenId4VpRejection.X5C_CHAIN_INVALID,
            assertThrows(OpenId4VpRefusal::class.java) {
                OpenId4VpRequestValidator.validate(requestUri, clientId, validJar, badRootTrust, now)
            }.reason,
        )
    }

    @Test
    fun mob03MinimumRetentionHandlesLongMaxValueWithoutOverflow() {
        val time = "2026-09-21T09:00:00Z"
        val written = Encoding.utcSecondsToEpoch(time)
        val record = LocalHistoryWriters.otherTransaction(
            transactionIdentifier = "mob03-record",
            time = time,
            completed = true,
            description = "Overflow boundary test record",
            projectFields = emptyMap(),
            nonCompletionReason = null,
        )

        val maxStore = LocalHistoryStore(MinimumRetentionPolicy.Pinned(Long.MAX_VALUE))
        maxStore.write(record)
        assertEquals(
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING,
            maxStore.deleteByUser("mob03-record", Long.MAX_VALUE, null),
        )
        assertEquals(
            HistoryDeletionOutcome.DELETED,
            maxStore.deleteByUser("mob03-record", Long.MAX_VALUE, ConsequenceWarning(true, "Consequence acknowledged.")),
        )

        val boundaryStore = LocalHistoryStore(MinimumRetentionPolicy.Pinned(Long.MAX_VALUE - written))
        boundaryStore.write(record)
        assertEquals(
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING,
            boundaryStore.deleteByUser("mob03-record", Long.MAX_VALUE - 1, null),
        )
        assertEquals(
            HistoryDeletionOutcome.DELETED,
            boundaryStore.deleteByUser("mob03-record", Long.MAX_VALUE, null),
        )
    }
}
