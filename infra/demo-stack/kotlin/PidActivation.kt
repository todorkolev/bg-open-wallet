package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.decodeBase64Url
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.pidprovider.PidConfiguration
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.PidProviderApplication
import bg.openwallet.pidprovider.ProtocolFailure
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.http.CacheControl
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import java.security.KeyFactory
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

private const val bindingType = "application/vnd.bg-open-wallet.demo-pid-activation-binding.v1+jws"
private const val maxCompactLength = 4_096
private val compactPattern = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")

internal fun pidProvider() {
    SpringApplicationBuilder(PidProviderApplication::class.java, DemoPidActivation::class.java).run()
}

/** The canonical receipt commits to both complete credentials. This companion binds
 * the public SD-JWT issuer token without disclosing either credential's private claims. */
@RestController
internal class DemoPidActivation(private val service: PidIssuanceService) {
    private val plannedTeardown = Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    private val key = KeyFactory.getInstance("EC").run {
        val decoder = Base64.getDecoder()
        KeyPair(
            generatePublic(X509EncodedKeySpec(decoder.decode(env("BGOW_PID_RECEIPT_PUBLIC_KEY_X509")))),
            generatePrivate(PKCS8EncodedKeySpec(decoder.decode(env("BGOW_PID_RECEIPT_PRIVATE_KEY_PKCS8")))),
        )
    }

    @PostMapping("/demo/pid-activation-binding", consumes = ["application/json"])
    fun binding(@RequestBody body: ByteArray): Mono<ResponseEntity<Map<String, String>>> =
        Mono.fromCallable {
            val response = ResponseEntity.status(400).cacheControl(CacheControl.noStore())
            val receipt = runCatching {
                require(body.size <= maxCompactLength + 32)
                val request = parseJson(body)
                require(request.keys == setOf("receipt"))
                request.getValue("receipt") as String
            }.getOrNull() ?: return@fromCallable response.build()
            val time = clock.instant()
            if (time >= plannedTeardown) return@fromCallable response.build()
            val claims = receiptClaims(receipt, key.public, run, time)
                ?: return@fromCallable response.build()
            val transaction = try {
                service.storeView(claims.getValue("issuance_transaction_id") as String)
            } catch (_: ProtocolFailure) {
                return@fromCallable response.build()
            }
            if (transaction.receipt?.receipt != receipt) return@fromCallable response.build()
            val issuerToken = transaction.issued.getValue(PidConfiguration.SD_JWT).encoded.bytes()
                .toString(Charsets.US_ASCII).substringBefore('~')
            val binding = jws(receiptHeader(key.public, bindingType), bindingClaims(receipt, issuerToken, run), key)
            ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(mapOf("binding" to binding))
        }.subscribeOn(Schedulers.boundedElastic())
}

internal fun validPidActivation(issuerToken: String, receipt: String, binding: String, key: PublicKey, runId: String, now: Instant): Boolean =
    receiptClaims(receipt, key, runId, now) != null &&
        signedClaims(binding, key, bindingType) == bindingClaims(receipt, issuerToken, runId)

private fun bindingClaims(receipt: String, issuerToken: String, runId: String) = mapOf(
    "run_id" to runId,
    "activation_receipt_sha256" to digest(receipt.toByteArray(Charsets.US_ASCII)),
    "sd_jwt_issuer_token_sha256" to digest(issuerToken.toByteArray(Charsets.US_ASCII)),
)

private fun receiptClaims(compact: String, key: PublicKey, runId: String, now: Instant): JsonObject? =
    signedClaims(compact, key, CanonicalPidProfile.activationReceiptType)?.takeIf { claims ->
        runCatching {
            val activated = Instant.parse(claims.getValue("activated_at") as String)
            val expires = Instant.parse(claims.getValue("expires_at") as String)
            claims["domain"] == CanonicalPidProfile.activationReceiptDomain &&
                claims["profile_id"] == CanonicalPidProfile.profileId && claims["run_id"] == runId &&
                (claims["issuance_transaction_id"] as String).matches(Regex("[A-Za-z0-9_-]{22}")) &&
                activated <= now && now < expires && expires == activated.plusSeconds(86_400)
        }.getOrDefault(false)
    }

private fun receiptHeader(key: PublicKey, type: String) =
    mapOf("alg" to "ES256", "kid" to kid(CanonicalPidProfile.activationReceiptKeyId, key), "typ" to type)

private fun signedClaims(compact: String, key: PublicKey, type: String): JsonObject? = runCatching {
    require(compact.length <= maxCompactLength && compactPattern.matches(compact))
    val (header, payload, encodedSignature) = compact.split('.')
    require(parseJson(decodeBase64Url(header)) == receiptHeader(key, type))
    val signature = decodeBase64Url(encodedSignature)
    require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(key)
        update("$header.$payload".toByteArray(Charsets.US_ASCII))
        verify(signature)
    })
    parseJson(decodeBase64Url(payload))
}.getOrNull()
