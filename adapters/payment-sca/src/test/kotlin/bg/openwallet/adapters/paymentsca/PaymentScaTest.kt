package bg.openwallet.adapters.paymentsca

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64

private val payloads = mapOf(
    Ts12TransactionType.PAYMENT to """{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR","amount":10.23}""",
    Ts12TransactionType.LOGIN_RISK to """{"transaction_id":"2","action":"Sign in"}""",
    Ts12TransactionType.ACCOUNT_ACCESS to """{"transaction_id":"3"}""",
    Ts12TransactionType.E_MANDATE to """{"transaction_id":"4","payment_payload":{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR","amount":10.23}}""",
)

internal fun paymentScaTests() {
    val directory = Path.of(System.getProperty("bgow.repository.root", "."), "upstream", "eu-digital-identity-wallet",
        "eudi-doc-standards-and-technical-specifications", "docs", "technical-specifications", "api")
    val schemas = Ts12TransactionType.entries.associateWith { Files.readAllBytes(directory.resolve(it.fileName)) }
    val catalogue = Ts12Catalogue(schemas)
    var count = 0
    fun test(name: String, action: () -> Unit) {
        action()
        count++
        println("PASS $name")
    }
    payloads.forEach { (type, payload) ->
        test("ts12-schema-${type.wireId}") { check(catalogue.validates(type, scaJson.readTree(payload))) }
    }
    test("ts12-schema-tampering") {
        check(runCatching { Ts12Catalogue(schemas + (Ts12TransactionType.PAYMENT to byteArrayOf(1))) }.isFailure)
        check(!catalogue.validates(Ts12TransactionType.PAYMENT, scaJson.readTree("""{"transaction_id":"1"}""")))
        check(!catalogue.validates(Ts12TransactionType.E_MANDATE,
            scaJson.readTree("""{"transaction_id":"1","payment_payload":{"transaction_id":"2"}}""")))
    }
    test("ts12-pattern-rejects-trailing-newline") {
        check(!catalogue.validates(Ts12TransactionType.PAYMENT,
            scaJson.readTree("""{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR\n","amount":10.23}""")))
        check(!catalogue.validates(Ts12TransactionType.PAYMENT,
            scaJson.readTree("""{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"\nEUR","amount":10.23}""")))
        check(!catalogue.validates(Ts12TransactionType.PAYMENT,
            scaJson.readTree("""{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR\r\n","amount":10.23}""")))
    }
    test("sca-connector-leaf-validity-on-curve-jwk-and-typed-request-id-refusal") {
        val baseTime = Instant.parse("2026-08-29T12:00:00Z")
        val clock = TestClock(baseTime)
        val leafKeys = generateP256()
        val encKeys = generateP256()
        val certDer = selfSignedP256Cert(leafKeys, baseTime.minusSeconds(60), baseTime.plusSeconds(3600))
        val policyBytes = testPolicyBytes()
        val registration = PaymentRpRegistration(
            rpId = PAYMENT_RP_ID,
            origin = PAYMENT_ORIGIN,
            purpose = "SYNTHETIC_TS12_SCA",
            transactionTypes = Ts12TransactionType.entries.map { it.id }.toSet(),
            leafDerSha256 = hexDigest(certDer),
            leafSpkiSha256 = hexDigest(leafKeys.public.encoded),
            leafKeyId = "payment-rp-request-signer.01",
        )
        val connector = ScaConnector(clock, { registration }, catalogue, hexDigest(policyBytes)) { true }
        val requestId = "A".repeat(43)
        val validEncPub = encKeys.public as ECPublicKey
        val validJar = buildSignedJar(
            leafKeys = leafKeys,
            certDer = certDer,
            policyBytes = policyBytes,
            requestId = requestId,
            iat = baseTime,
            jwkX = fixed32(validEncPub.w.affineX),
            jwkY = fixed32(validEncPub.w.affineY),
        )

        // Control: valid JAR passes.
        check(connector.forward(PAYMENT_RP_ID, requestId, validJar).walletRequest().contentEquals(validJar))

        // ADP-12: invalid requestId throws typed ScaRefusal(INVALID_REQUEST_JAR).
        val badReqIdFailure = runCatching { connector.forward(PAYMENT_RP_ID, "short-id", validJar) }.exceptionOrNull()
        check(badReqIdFailure is ScaRefusal && badReqIdFailure.code == ScaRefusalCode.INVALID_REQUEST_JAR) {
            "expected ScaRefusal(INVALID_REQUEST_JAR), got $badReqIdFailure"
        }

        // ADP-10: off-curve (0, 0) ECDH-ES JWK is refused with WRONG_POLICY.
        val zeroCoord = ByteArray(32)
        val offCurveJar = buildSignedJar(
            leafKeys = leafKeys,
            certDer = certDer,
            policyBytes = policyBytes,
            requestId = requestId,
            iat = baseTime,
            jwkX = zeroCoord,
            jwkY = zeroCoord,
        )
        val offCurveFailure = runCatching { connector.forward(PAYMENT_RP_ID, requestId, offCurveJar) }.exceptionOrNull()
        check(offCurveFailure is ScaRefusal && offCurveFailure.code == ScaRefusalCode.WRONG_POLICY) {
            "expected ScaRefusal(WRONG_POLICY) for (0,0) JWK, got $offCurveFailure"
        }

        // ADP-10: expired leaf certificate is refused with INVALID_REQUEST_JAR.
        clock.now = baseTime.plusSeconds(3601)
        val expiredLeafJar = buildSignedJar(
            leafKeys = leafKeys,
            certDer = certDer,
            policyBytes = policyBytes,
            requestId = requestId,
            iat = clock.now,
            jwkX = fixed32(validEncPub.w.affineX),
            jwkY = fixed32(validEncPub.w.affineY),
        )
        val expiredFailure = runCatching { connector.forward(PAYMENT_RP_ID, requestId, expiredLeafJar) }.exceptionOrNull()
        check(expiredFailure is ScaRefusal && expiredFailure.code == ScaRefusalCode.INVALID_REQUEST_JAR) {
            "expected ScaRefusal(INVALID_REQUEST_JAR) for expired leaf, got $expiredFailure"
        }

        // ADP-10: not-yet-valid leaf certificate is refused with INVALID_REQUEST_JAR.
        clock.now = baseTime.minusSeconds(120)
        val futureLeafJar = buildSignedJar(
            leafKeys = leafKeys,
            certDer = certDer,
            policyBytes = policyBytes,
            requestId = requestId,
            iat = clock.now,
            jwkX = fixed32(validEncPub.w.affineX),
            jwkY = fixed32(validEncPub.w.affineY),
        )
        val futureFailure = runCatching { connector.forward(PAYMENT_RP_ID, requestId, futureLeafJar) }.exceptionOrNull()
        check(futureFailure is ScaRefusal && futureFailure.code == ScaRefusalCode.INVALID_REQUEST_JAR) {
            "expected ScaRefusal(INVALID_REQUEST_JAR) for not-yet-valid leaf, got $futureFailure"
        }

        // F-04: extra properties in dcql_query, credential object, or meta are refused with WRONG_POLICY.
        clock.now = baseTime
        val extraDcqlQueries = listOf(
            mapOf(
                "credentials" to listOf(
                    mapOf("id" to "sca", "format" to "dc+sd-jwt", "meta" to mapOf("vct_values" to listOf(SCA_VCT))),
                ),
                "credential_sets" to listOf(mapOf("options" to listOf(listOf("sca")))),
            ),
            mapOf(
                "credentials" to listOf(
                    mapOf(
                        "id" to "sca",
                        "format" to "dc+sd-jwt",
                        "meta" to mapOf("vct_values" to listOf(SCA_VCT)),
                        "claims" to listOf(mapOf("path" to listOf("given_name"))),
                    ),
                ),
            ),
            mapOf(
                "credentials" to listOf(
                    mapOf(
                        "id" to "sca",
                        "format" to "dc+sd-jwt",
                        "meta" to mapOf("vct_values" to listOf(SCA_VCT)),
                        "claim_sets" to listOf(listOf("given_name")),
                    ),
                ),
            ),
            mapOf(
                "credentials" to listOf(
                    mapOf(
                        "id" to "sca",
                        "format" to "dc+sd-jwt",
                        "meta" to mapOf("vct_values" to listOf(SCA_VCT), "doctype_value" to "eu.europa.ec.eudi.pid.1"),
                    ),
                ),
            ),
        )
        extraDcqlQueries.forEachIndexed { idx, extraDcql ->
            val badDcqlJar = buildSignedJar(
                leafKeys = leafKeys,
                certDer = certDer,
                policyBytes = policyBytes,
                requestId = requestId,
                iat = baseTime,
                jwkX = fixed32(validEncPub.w.affineX),
                jwkY = fixed32(validEncPub.w.affineY),
                dcqlQuery = extraDcql,
            )
            val failure = runCatching { connector.forward(PAYMENT_RP_ID, requestId, badDcqlJar) }.exceptionOrNull()
            check(failure is ScaRefusal && failure.code == ScaRefusalCode.WRONG_POLICY) {
                "expected ScaRefusal(WRONG_POLICY) for extra dcql_query property case #$idx, got $failure"
            }
        }
    }
    test("payment-connector-has-no-issuer-entry-point") {
        val methods = ScaConnector::class.java.declaredMethods
            .filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }.map { it.name }.toSet()
        check(methods == setOf("forward", "assertPeerAvailable"))
    }
    test("separate-idempotent-payment-states") {
        val clock = TestClock(Instant.parse("2026-08-29T12:00:00Z"))
        val store = PaymentStateStore(clock)
        val binding = ScaRequestBinding("request", "audience", "nonce", "direct_post.jwt", "hash", clock.now.plusSeconds(300))
        store.open(binding)
        val authenticated = store.authenticate(binding.requestId, ScaAuthentication.AUTHENTICATED)
        check(authenticated == PaymentStates(authentication = ScaAuthentication.AUTHENTICATED))
        check(store.authenticate(binding.requestId, ScaAuthentication.AUTHENTICATED) == authenticated)
        val acknowledged = store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED)
        check(acknowledged.decision == PaymentDecision.PENDING)
        check(store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED) == acknowledged)
        check(runCatching { store.decide(binding.requestId, PaymentDecision.SETTLED) }.isFailure)
        val accepted = store.decide(binding.requestId, PaymentDecision.ACCEPTED)
        check(store.decide(binding.requestId, PaymentDecision.ACCEPTED) == accepted)
        val settled = store.decide(binding.requestId, PaymentDecision.SETTLED)
        check(settled.decision == PaymentDecision.SETTLED && store.decide(binding.requestId, PaymentDecision.SETTLED) == settled)
        check(store.decide(binding.requestId, PaymentDecision.ACCEPTED) == settled)
        clock.now = binding.expiresAt
        store.purgeExpired()
        check((runCatching { store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED) }
            .exceptionOrNull() as? ScaRefusal)?.code == ScaRefusalCode.EXPIRED_CONSENT)
    }
    println("ADP-SCA FULL tests passed: $count")
}

private class TestClock(var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = fixed(now, zone)
    override fun instant(): Instant = now
}

private fun generateP256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun fixed32(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
        else -> ByteArray(32).also { raw.copyInto(it, 32 - raw.size) }
    }
}

private fun b64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

private fun testPolicyBytes(): ByteArray = scaJson.writeValueAsBytes(
    mapOf(
        "vct" to SCA_VCT,
        "category" to "urn:eu:europa:ec:eudi:sua:sca",
        "transaction_data_types" to Ts12TransactionType.entries.associate {
            it.id to mapOf(
                "schema_sha256" to it.schemaSha256,
                "ui_labels" to mapOf("bg" to mapOf("title" to "Потвърди"), "en" to mapOf("title" to "Confirm")),
            )
        },
        "disclosure_policy" to mapOf("purpose" to "sca_authentication", "retain" to false),
    ),
)

private fun buildSignedJar(
    leafKeys: KeyPair,
    certDer: ByteArray,
    policyBytes: ByteArray,
    requestId: String,
    iat: Instant,
    jwkX: ByteArray,
    jwkY: ByteArray,
    dcqlQuery: Map<String, Any> = mapOf(
        "credentials" to listOf(
            mapOf(
                "id" to "sca",
                "format" to "dc+sd-jwt",
                "meta" to mapOf("vct_values" to listOf(SCA_VCT)),
            ),
        ),
    ),
): ByteArray {
    val header = b64Url(
        scaJson.writeValueAsBytes(
            mapOf(
                "alg" to "ES256",
                "typ" to "oauth-authz-req+jwt",
                "x5c" to listOf(Base64.getEncoder().encodeToString(certDer)),
            ),
        ),
    )
    val txData = b64Url(
        scaJson.writeValueAsBytes(
            mapOf(
                "type" to Ts12TransactionType.PAYMENT.id,
                "credential_ids" to listOf("sca"),
                "transaction_data_hashes_alg" to listOf("sha-256"),
                "payload" to scaJson.readTree(payloads.getValue(Ts12TransactionType.PAYMENT)),
            ),
        ),
    )
    val payload = b64Url(
        scaJson.writeValueAsBytes(
            mapOf(
                "client_id" to "x509_hash:${b64Url(sha256(certDer))}",
                "transaction_data" to listOf(txData),
                "sca_attestation_policy" to b64Url(policyBytes),
                "dcql_query" to dcqlQuery,
                "response_mode" to SCA_RESPONSE_MODE,
                "response_type" to "vp_token",
                "response_uri" to "$PAYMENT_ORIGIN/oid4vp/response/$requestId",
                "client_metadata" to mapOf(
                    "encrypted_response_enc_values_supported" to listOf("A256GCM", "A128GCM"),
                    "jwks" to mapOf(
                        "keys" to listOf(
                            mapOf(
                                "alg" to "ECDH-ES",
                                "use" to "enc",
                                "kty" to "EC",
                                "crv" to "P-256",
                                "x" to b64Url(jwkX),
                                "y" to b64Url(jwkY),
                            ),
                        ),
                    ),
                ),
                "iat" to iat.epochSecond,
                "exp" to iat.plusSeconds(300).epochSecond,
                "nonce" to b64Url(ByteArray(32) { 7 }),
            ),
        ),
    )
    val signingInput = "$header.$payload"
    val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(leafKeys.private)
        update(signingInput.toByteArray(US_ASCII))
        sign()
    }
    return "$signingInput.${b64Url(sig)}".toByteArray(US_ASCII)
}

private fun selfSignedP256Cert(keys: KeyPair, notBefore: Instant, notAfter: Instant): ByteArray {
    fun derLen(length: Int): ByteArray = when {
        length < 0x80 -> byteArrayOf(length.toByte())
        length < 0x100 -> byteArrayOf(0x81.toByte(), length.toByte())
        else -> byteArrayOf(0x82.toByte(), (length shr 8).toByte(), length.toByte())
    }
    fun derTlv(tag: Int, vararg chunks: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply { chunks.forEach(::write) }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(tag)
            write(derLen(body.size))
            write(body)
        }.toByteArray()
    }
    fun utcTime(instant: Instant): ByteArray {
        val formatted = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(instant)
        return derTlv(0x17, formatted.toByteArray(US_ASCII))
    }
    val ecdsaSha256Oid = byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)
    val algId = derTlv(0x30, ecdsaSha256Oid)
    val cnOid = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
    val cnName = derTlv(0x30, derTlv(0x31, derTlv(0x30, cnOid, derTlv(0x0C, "sca-test".toByteArray(UTF_8)))))
    val version = derTlv(0xA0, derTlv(0x02, byteArrayOf(0x02)))
    val serial = derTlv(0x02, byteArrayOf(0x01))
    val validity = derTlv(0x30, utcTime(notBefore), utcTime(notAfter))
    val tbs = derTlv(0x30, version, serial, algId, cnName, validity, cnName, keys.public.encoded)
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(keys.private)
        update(tbs)
        sign()
    }
    val sigBits = derTlv(0x03, byteArrayOf(0x00), signature)
    return derTlv(0x30, tbs, algId, sigBits)
}
