package bg.openwallet.adapters.paymentsca

import java.math.BigInteger
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.Date
import tools.jackson.databind.JsonNode

const val PAYMENT_RP_ID = "rp-syn-ts12-payment"
const val PAYMENT_ORIGIN = "https://payment.rp.bg-open-wallet.test"
const val SCA_VCT = "urn:bg-open-wallet:synthetic:sca:1"
const val SCA_RESPONSE_MODE = "direct_post.jwt"

data class PaymentRpRegistration(
    val rpId: String,
    val origin: String,
    val purpose: String,
    val transactionTypes: Set<String>,
    val leafDerSha256: String,
    val leafSpkiSha256: String,
    val leafKeyId: String,
)

fun interface PaymentRpProjection {
    /** The current authenticated local FULL projection. */
    fun registeredPaymentRp(): PaymentRpRegistration?
}

enum class ScaRefusalCode { RP_REVOKED, WRONG_POLICY, INVALID_REQUEST_JAR, PSP_OUTAGE, EXPIRED_CONSENT, CANCELLED }
class ScaRefusal(val code: ScaRefusalCode) : IllegalStateException(code.name)

class ScaRequestBinding internal constructor(
    val requestId: String,
    val audience: String,
    val nonce: String,
    val responseMode: String,
    val transactionHash: String,
    val expiresAt: Instant,
)

class ScaHandoff internal constructor(val binding: ScaRequestBinding, jar: ByteArray) {
    private val signedRequest = jar.copyOf()
    fun walletRequest(): ByteArray = signedRequest.copyOf()
}

/** Carries the exact verified JAR. The connector has no credential issuing or signing authority. */
class ScaConnector(
    private val clock: Clock,
    private val projection: PaymentRpProjection,
    private val catalogue: Ts12Catalogue,
    private val expectedPolicySha256: String,
    private val pspAvailable: () -> Boolean,
) {
    init { require(expectedPolicySha256.matches(Regex("[a-f0-9]{64}"))) }

    fun assertPeerAvailable() {
        if (!runCatching(pspAvailable).getOrDefault(false)) throw ScaRefusal(ScaRefusalCode.PSP_OUTAGE)
    }

    fun forward(actor: String, requestId: String, compact: ByteArray): ScaHandoff {
        val rp = projection.registeredPaymentRp()
        if (actor != PAYMENT_RP_ID || rp?.rpId != actor || rp.origin != PAYMENT_ORIGIN ||
            rp.purpose != "SYNTHETIC_TS12_SCA" || !rp.leafKeyId.startsWith("payment-rp-request-signer.")
        ) throw ScaRefusal(ScaRefusalCode.RP_REVOKED)
        assertPeerAvailable()
        if (!requestId.matches(Regex("[A-Za-z0-9_-]{43}"))) throw ScaRefusal(ScaRefusalCode.INVALID_REQUEST_JAR)
        if (compact.size !in 1..131_072) throw ScaRefusal(ScaRefusalCode.INVALID_REQUEST_JAR)
        val snapshot = compact.copyOf()
        val body = try {
            val parts = snapshot.toString(US_ASCII).split('.', limit = 4)
            require(parts.size == 3)
            val header = scaJson.readTree(decode(parts[0]))
            require(header.propertyNames().toSet() == setOf("alg", "typ", "x5c"))
            require(header["alg"].asString() == "ES256" && header["typ"].asString() == "oauth-authz-req+jwt")
            val x5c = header["x5c"]
            require(x5c.isArray && x5c.size() == 1)
            val der = Base64.getDecoder().decode(x5c[0].asString())
            require(hexDigest(der) == rp.leafDerSha256)
            val leaf = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
            leaf.checkValidity(Date.from(clock.instant()))
            val publicKey = leaf.publicKey as ECPublicKey
            require(publicKey.params.curve.field.fieldSize == 256 && hexDigest(publicKey.encoded) == rp.leafSpkiSha256)
            val signature = decode(parts[2])
            require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(publicKey)
                update("${parts[0]}.${parts[1]}".toByteArray(US_ASCII))
                verify(signature)
            })
            scaJson.readTree(decode(parts[1])).also {
                require(it["client_id"].asString() == "x509_hash:${encode(sha256(der))}")
            }
        } catch (_: Exception) {
            throw ScaRefusal(ScaRefusalCode.INVALID_REQUEST_JAR)
        }

        val binding = try {
            val encodedTransaction = one(body["transaction_data"]).asString()
            val transaction = scaJson.readTree(decode(encodedTransaction))
            val type = Ts12TransactionType.entries.single { it.id == transaction["type"].asString() }
            require(type.id in rp.transactionTypes)
            require(transaction.propertyNames().toSet() == setOf("type", "credential_ids", "transaction_data_hashes_alg", "payload"))
            require(one(transaction["credential_ids"]).asString() == "sca")
            require(one(transaction["transaction_data_hashes_alg"]).asString() == "sha-256")
            require(catalogue.validates(type, transaction["payload"]))
            val policy = body["sca_attestation_policy"].asString()
            admitPolicy(decode(policy))
            val dcqlQuery = body["dcql_query"]
            require(dcqlQuery != null && dcqlQuery.isObject && dcqlQuery.propertyNames().toSet() == setOf("credentials"))
            val dcql = one(dcqlQuery["credentials"])
            require(dcql.isObject && dcql.propertyNames().toSet() == setOf("id", "format", "meta"))
            val dcqlMeta = dcql["meta"]
            require(dcqlMeta != null && dcqlMeta.isObject && dcqlMeta.propertyNames().toSet() == setOf("vct_values"))
            require(dcql["id"].asString() == "sca" && dcql["format"].asString() == "dc+sd-jwt" &&
                one(dcqlMeta["vct_values"]).asString() == SCA_VCT)
            val mode = body["response_mode"].asString()
            require(mode == SCA_RESPONSE_MODE && body["response_type"].asString() == "vp_token" &&
                body["response_uri"].asString() == "$PAYMENT_ORIGIN/oid4vp/response/$requestId")
            val metadata = body["client_metadata"]
            val algorithms = metadata["encrypted_response_enc_values_supported"]
            require(algorithms.isArray && algorithms.toList().map { it.asString() } == listOf("A256GCM", "A128GCM"))
            val responseKey = one(metadata["jwks"]["keys"])
            require(responseKey["alg"].asString() == "ECDH-ES" && responseKey["use"].asString() == "enc" &&
                responseKey["kty"].asString() == "EC" && responseKey["crv"].asString() == "P-256")
            val xBytes = decode(responseKey["x"].asString())
            val yBytes = decode(responseKey["y"].asString())
            require(xBytes.size == 32 && yBytes.size == 32)
            requireValidP256Point(xBytes, yBytes)
            val expiry = Instant.ofEpochSecond(body["exp"].asLong())
            val issued = Instant.ofEpochSecond(body["iat"].asLong())
            require(expiry == issued.plusSeconds(300) && !issued.isAfter(clock.instant()))
            if (!clock.instant().isBefore(expiry)) throw ScaRefusal(ScaRefusalCode.EXPIRED_CONSENT)
            val nonce = body["nonce"].asString()
            require(decode(nonce).size == 32)
            ScaRequestBinding(requestId, body["client_id"].asString(), nonce, mode,
                encode(sha256(encodedTransaction.toByteArray(US_ASCII))), expiry)
        } catch (failure: ScaRefusal) {
            throw failure
        } catch (_: Exception) {
            throw ScaRefusal(ScaRefusalCode.WRONG_POLICY)
        }
        return ScaHandoff(binding, snapshot)
    }

    private fun admitPolicy(bytes: ByteArray) {
        require(bytes.size in 1..32_768 && hexDigest(bytes) == expectedPolicySha256)
        val policy = scaJson.readTree(bytes)
        require(policy.propertyNames().toSet() == setOf("vct", "category", "transaction_data_types", "disclosure_policy"))
        require(policy["vct"].asString() == SCA_VCT && policy["category"].asString() == "urn:eu:europa:ec:eudi:sua:sca")
        val transactions = policy["transaction_data_types"]
        require(transactions.isObject && transactions.propertyNames().toSet() == Ts12TransactionType.entries.map { it.id }.toSet())
        Ts12TransactionType.entries.forEach { type ->
            val entry = transactions[type.id]
            require(entry.propertyNames().toSet() == setOf("schema_sha256", "ui_labels") &&
                entry["schema_sha256"].asString() == type.schemaSha256)
            val labels = entry["ui_labels"]
            require(labels.isObject && labels.propertyNames().toSet() == setOf("bg", "en"))
            val languages = labels.toList()
            require(languages.all { it.isObject && !it.isEmpty && it.all { label -> label.isString && label.asString().isNotBlank() } })
            require(languages[0].propertyNames().toSet() == languages[1].propertyNames().toSet())
        }
        val disclosure = policy["disclosure_policy"]
        require(disclosure.isObject && !disclosure.isEmpty)
    }

    private fun one(value: JsonNode): JsonNode {
        require(value.isArray && value.size() == 1)
        return value[0]
    }

    private fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { require(encode(it) == value) }
}

private val P256_PARAMS: ECParameterSpec = AlgorithmParameters.getInstance("EC").run {
    init(ECGenParameterSpec("secp256r1"))
    getParameterSpec(ECParameterSpec::class.java)
}

private fun requireValidP256Point(xBytes: ByteArray, yBytes: ByteArray) {
    val field = P256_PARAMS.curve.field as ECFieldFp
    val p = field.p
    val a = P256_PARAMS.curve.a
    val b = P256_PARAMS.curve.b
    val x = BigInteger(1, xBytes)
    val y = BigInteger(1, yBytes)
    require(x >= BigInteger.ZERO && x < p && y >= BigInteger.ZERO && y < p)
    val lhs = y.multiply(y).mod(p)
    val rhs = x.modPow(BigInteger.valueOf(3), p).add(a.multiply(x)).add(b).mod(p)
    require(lhs == rhs)
    KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), P256_PARAMS))
}
