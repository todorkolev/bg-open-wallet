package bg.openwallet.androidwallet

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Collections
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class OnlinePresentationState { REQUEST_FETCHED, AUTHORIZED, RESPONDED, TERMINATED }
enum class PresentationFetchStatus(val httpStatus: Int) { OK(200), GONE(410) }
enum class DisclosureValueKind { TEXT, BOOLEAN }
enum class ProximityTransport { QR_BLE_GATT, NFC, WIFI_AWARE, BLE_L2CAP, REVERSE_RETRIEVAL }

sealed interface DisclosureValue {
    val kind: DisclosureValueKind
}

data class TextDisclosureValue(val value: String) : DisclosureValue {
    override val kind = DisclosureValueKind.TEXT

    init {
        Encoding.requirePrintableUtf8(value, 1, 512, "disclosure text")
    }
}

data class BooleanDisclosureValue(val value: Boolean) : DisclosureValue {
    override val kind = DisclosureValueKind.BOOLEAN
}

data class LocalDisclosureCache(
    val activationReceipt: PidPairActivationReceipt,
    val signedPolicyDigest: String,
    val attributes: Map<String, DisclosureValue>,
) {
    init {
        requireDigest(signedPolicyDigest, "signed disclosure policy")
        require(activationReceipt.gateLiftCount == 1) { "PID pair cache is not atomically activated" }
        require(attributes.isNotEmpty()) { "signed local disclosure cache is empty" }
        attributes.keys.forEach { Encoding.requireVisibleAscii(it, 1, 128, "attribute name") }
    }
}

class DisclosureAuthorization(
    val authorizationId: String,
    val policyDigest: String,
    chosenAttributes: Set<String>,
    val issuedAt: Long,
    val expiresAt: Long,
    val userSelected: Boolean,
) {
    val chosenAttributes: Set<String> = Collections.unmodifiableSet(LinkedHashSet(chosenAttributes))
    private var consumed = false

    init {
        requireId128(authorizationId, "disclosure authorization")
        requireDigest(policyDigest, "disclosure authorization policy")
        require(this.chosenAttributes.isNotEmpty()) { "fresh disclosure choice is empty" }
        this.chosenAttributes.forEach { Encoding.requireVisibleAscii(it, 1, 128, "chosen attribute") }
        val withinLifetime = issuedAt < expiresAt &&
            (issuedAt > Long.MAX_VALUE - 300L || expiresAt <= issuedAt + 300L)
        require(withinLifetime) { "disclosure authorization lifetime is invalid" }
        require(userSelected) { "fresh user choice is required" }
    }

    @Synchronized
    internal fun consume(expectedPolicyDigest: String, requestedAttributes: Set<String>, trustedNow: Long) {
        require(!consumed) { "disclosure authorization was already used" }
        require(policyDigest == expectedPolicyDigest) { "disclosure policy changed after authorization" }
        require(chosenAttributes == requestedAttributes) { "fresh choice does not match the exact disclosure" }
        require(trustedNow in issuedAt until expiresAt) { "disclosure authorization is stale" }
        consumed = true
    }
}

data class MinimizedDisclosure(
    val policyDigest: String,
    val attributes: Map<String, DisclosureValue>,
)

data class PresentationFetchResult(
    val status: PresentationFetchStatus,
    val body: ByteArray,
) {
    init {
        require((status == PresentationFetchStatus.OK) == body.isNotEmpty()) { "presentation fetch body/status mismatch" }
    }
}

object DisclosureMinimizer {
    const val AGE_ATTRIBUTE = "age_over_18"
    const val AGE_DOCUMENT_TYPE = "eu.europa.ec.av.1"
    const val PID_DOCUMENT_TYPE = "eu.europa.ec.eudi.pid.1"

    /**
     * Proximity age checks may be answered from a dedicated age-verification attestation or from a
     * PID instance; in both cases only `age_over_18` from the namespace equal to the docType is
     * ever disclosed.
     */
    val AGE_PRESENTABLE_DOCUMENT_TYPES: Set<String> = setOf(AGE_DOCUMENT_TYPE, PID_DOCUMENT_TYPE)

    fun authorize(
        cache: LocalDisclosureCache,
        requestedAttributes: Set<String>,
        allowlistedAttributes: Set<String>,
        authorization: DisclosureAuthorization,
        trustedNow: Long,
    ): MinimizedDisclosure {
        require(trustedNow in cache.activationReceipt.activatedAt until cache.activationReceipt.expiresAt) {
            "signed local PID-pair cache is not active"
        }
        require(requestedAttributes.isNotEmpty()) { "empty disclosure is prohibited" }
        require(requestedAttributes.all { it in allowlistedAttributes }) { "request exceeds the attribute allowlist" }
        require(requestedAttributes.all { it in cache.attributes }) { "complete signed local cache does not satisfy the request" }
        if (AGE_ATTRIBUTE in requestedAttributes) {
            require(cache.attributes[AGE_ATTRIBUTE] is BooleanDisclosureValue) { "age_over_18 must be Boolean" }
        }
        authorization.consume(cache.signedPolicyDigest, requestedAttributes, trustedNow)
        return MinimizedDisclosure(
            cache.signedPolicyDigest,
            requestedAttributes.sorted().associateWith { requireNotNull(cache.attributes[it]) },
        )
    }
}

class OnlinePresentationClient {
    companion object {
        const val REQUEST_URI_TTL_SECONDS = 300L
    }

    var state: OnlinePresentationState? = null
        private set
    private var requestUri: String? = null
    private var jar: ByteArray? = null
    private var expiresAt = 0L
    private var validatedRequest: ValidatedOpenId4VpRequest? = null
    private var responseCreated = false

    fun fetch(
        requestUri: String,
        invocationClientId: String,
        jarBytes: ByteArray,
        trust: OpenId4VpTrust,
        trustedNow: Long,
    ): PresentationFetchResult {
        Encoding.requireVisibleAscii(requestUri, 1, 512, "request_uri")
        val currentState = state
        if (currentState == OnlinePresentationState.RESPONDED || currentState == OnlinePresentationState.TERMINATED) {
            return gone()
        }
        if (currentState != null && trustedNow >= expiresAt) return gone()
        if (currentState == null) {
            val validated = OpenId4VpRequestValidator.validate(requestUri, invocationClientId, jarBytes, trust, trustedNow)
            this.requestUri = requestUri
            jar = jarBytes.copyOf()
            expiresAt = validated.expiresAt
            validatedRequest = validated
            state = OnlinePresentationState.REQUEST_FETCHED
            return PresentationFetchResult(PresentationFetchStatus.OK, jarBytes.copyOf())
        }
        if (this.requestUri != requestUri || !requireNotNull(jar).contentEquals(jarBytes)) return gone()
        return PresentationFetchResult(PresentationFetchStatus.OK, requireNotNull(jar).copyOf())
    }

    fun authorize(
        cache: LocalDisclosureCache,
        requestedAttributes: Set<String>,
        allowlistedAttributes: Set<String>,
        authorization: DisclosureAuthorization,
        trustedNow: Long,
    ): MinimizedDisclosure {
        require(state == OnlinePresentationState.REQUEST_FETCHED && trustedNow < expiresAt) {
            "online presentation request is not authorizable"
        }
        require(requestedAttributes == requireNotNull(validatedRequest).requestedClaims) {
            "authorization does not satisfy the signed DCQL query"
        }
        return DisclosureMinimizer.authorize(cache, requestedAttributes, allowlistedAttributes, authorization, trustedNow)
            .also { state = OnlinePresentationState.AUTHORIZED }
    }

    private var encryptedResponseDigest: String? = null

    fun encryptResponse(
        pidPresentation: String,
        entropy: OpenId4VpEntropy = SecureOpenId4VpEntropy,
        trustedNow: Long? = null,
    ): ByteArray {
        require(state == OnlinePresentationState.AUTHORIZED) { "online presentation is not authorized" }
        require(trustedNow == null || trustedNow < expiresAt) { "online presentation request expired" }
        require(!responseCreated) { "online response key must be fresh and single use" }
        return OpenId4VpResponseEncryptor.encrypt(requireNotNull(validatedRequest), pidPresentation, entropy)
            .also {
                responseCreated = true
                encryptedResponseDigest = Encoding.lowercaseHex(Encoding.sha256(it))
            }
    }

    fun acceptResponse(presentationDigest: String) {
        require(state == OnlinePresentationState.AUTHORIZED) { "online presentation is not authorized" }
        requireDigest(presentationDigest, "presentation response")
        val expected = encryptedResponseDigest
        require(expected == null || expected == presentationDigest) { "presentation response digest mismatch" }
        state = OnlinePresentationState.RESPONDED
    }

    fun terminate() {
        require(state == OnlinePresentationState.RESPONDED) { "online response has not been accepted" }
        jar?.fill(0)
        jar = null
        validatedRequest = null
        state = OnlinePresentationState.TERMINATED
    }

    private fun gone(): PresentationFetchResult {
        jar?.fill(0)
        jar = null
        validatedRequest = null
        state = OnlinePresentationState.TERMINATED
        return PresentationFetchResult(PresentationFetchStatus.GONE, ByteArray(0))
    }
}

class ProximitySessionBinding(
    val walletSessionPublicKey: PublicKey,
    val readerSessionPublicKey: PublicKey,
    val readerLeafCertificate: X509Certificate,
    val credentialDeviceAuthPublicKey: PublicKey,
) {
    val walletSessionKeyJkt = rfc7638Thumbprint(walletSessionPublicKey)
    val readerSessionKeyJkt = rfc7638Thumbprint(readerSessionPublicKey)
    val readerAuthLeafSpkiSha256 = Encoding.lowercaseHex(Encoding.sha256(readerLeafCertificate.publicKey.encoded))
    val credentialDeviceAuthKeyJkt = rfc7638Thumbprint(credentialDeviceAuthPublicKey)

    init {
        val keys = listOf(
            walletSessionPublicKey,
            readerSessionPublicKey,
            readerLeafCertificate.publicKey,
            credentialDeviceAuthPublicKey,
        )
        keys.forEach(X509Certificates::requireP256)
        val spkiIdentities = keys.map { Encoding.lowercaseHex(Encoding.sha256(it.encoded)) }
        require(spkiIdentities.toSet().size == 4) { "cryptographic key purposes are not pairwise distinct" }
    }

    companion object {
        fun rfc7638Thumbprint(publicKey: PublicKey): String {
            X509Certificates.requireP256(publicKey)
            val ec = publicKey as ECPublicKey
            fun coordinate(value: java.math.BigInteger): String {
                val raw = value.toByteArray()
                val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
                require(unsigned.size <= 32) { "P-256 coordinate is too large" }
                return Encoding.base64Url(ByteArray(32 - unsigned.size) + unsigned)
            }
            val canonicalJwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${coordinate(ec.w.affineX)}\",\"y\":\"${coordinate(ec.w.affineY)}\"}"
            return Encoding.base64Url(Encoding.sha256(canonicalJwk.toByteArray(Charsets.US_ASCII)))
        }
    }
}

/**
 * Wallet-owned ISO/IEC 18013-5 device engagement and session establishment for the mdoc
 * (BLE GATT peripheral) role. The engagement is offered by QR code or NFC static handover; the
 * platform radios carry the exact SessionEstablishment/SessionData bytes produced here. Wi-Fi Aware,
 * L2CAP, reverse engagement and server retrieval are not supported.
 */
class WalletOwnedMdocEngagement private constructor(
    private val walletSessionKey: KeyPair,
    encodedDeviceEngagement: ByteArray,
    eDeviceKey: ByteArray,
    val qrUri: String,
    val bleServiceUuid: String,
) {
    val walletSessionPublicKey: PublicKey get() = walletSessionKey.public
    private val engagementBytes = encodedDeviceEngagement.copyOf()
    val encodedDeviceEngagement: ByteArray get() = engagementBytes.copyOf()
    private val eDeviceKeyBytesInternal = eDeviceKey.copyOf()
    val eDeviceKeyBytes: ByteArray get() = eDeviceKeyBytesInternal.copyOf()

    private var established = false

    val isConsumed: Boolean
        @Synchronized get() = established

    @Synchronized
    fun establish(
        readerSessionPublicKey: PublicKey,
        handoverCbor: ByteArray? = null,
    ): EstablishedMdocSession = establishWithReaderKeyBytes(
        readerSessionPublicKey,
        tag24(CborEncoding.bytes(coseKey(readerSessionPublicKey))),
        handoverCbor,
    )

    /**
     * Establishes the session using the exact `EReaderKeyBytes` (Tag 24) received from the reader so
     * the SessionTranscript is byte-identical to the reader's, even when its COSE_Key carries
     * additional labels (for example `kid` or `alg`) or a different label order.
     */
    @Synchronized
    private fun establishWithReaderKeyBytes(
        readerSessionPublicKey: PublicKey,
        readerKeyBytes: ByteArray,
        handoverCbor: ByteArray?,
    ): EstablishedMdocSession {
        check(!established) { "Engagement was already used" }
        X509Certificates.requireP256(readerSessionPublicKey)
        require(!readerSessionPublicKey.encoded.contentEquals(walletSessionKey.public.encoded)) {
            "reader and wallet session keys are not distinct"
        }
        val handover = if (handoverCbor == null) {
            CborEncoding.nullValue()
        } else {
            require(handoverCbor.isNotEmpty()) { "handover CBOR must not be empty" }
            handoverCbor.copyOf()
        }
        established = true
        val transcript = CborEncoding.array(
            tag24(CborEncoding.bytes(engagementBytes)),
            readerKeyBytes,
            handover,
        )
        val secret = KeyAgreement.getInstance("ECDH").run {
            init(walletSessionKey.private)
            doPhase(readerSessionPublicKey, true)
            generateSecret()
        }
        return try {
            val salt = Encoding.sha256(tag24(CborEncoding.bytes(transcript)))
            val deviceKey = hkdfSha256(secret, salt, "SKDevice".toByteArray(Charsets.US_ASCII))
            try {
                val readerKey = hkdfSha256(secret, salt, "SKReader".toByteArray(Charsets.US_ASCII))
                try {
                    EstablishedMdocSession(transcript, deviceKey, readerKey)
                } finally {
                    readerKey.fill(0)
                }
            } finally {
                deviceKey.fill(0)
            }
        } finally {
            secret.fill(0)
        }
    }

    /**
     * Opens an incoming ISO/IEC 18013-5 §9.1.1.4 `SessionEstablishment` message, establishes the
     * ephemeral ECDH session, and decrypts the reader's `DeviceRequest` WITHOUT transmitting a
     * response so the holder UI can obtain explicit user consent before releasing any credential.
     */
    fun openIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        handoverCbor: ByteArray? = null,
    ): IncomingMdocSessionRequest {
        val parsed = parseSessionEstablishment(sessionEstablishmentCbor)
        return try {
            val session = establishWithReaderKeyBytes(parsed.readerPublicKey, parsed.readerKeyBytes, handoverCbor)
            try {
                val plaintextRequest = session.decryptReaderCiphertext(parsed.encryptedData)
                try {
                    IncomingMdocSessionRequest(session, plaintextRequest)
                } finally {
                    plaintextRequest.fill(0)
                }
            } catch (error: Throwable) {
                session.close()
                throw error
            }
        } finally {
            parsed.encryptedData.fill(0)
        }
    }

    /**
     * Processes an ISO/IEC 18013-5 §9.1.1.4 `SessionEstablishment` CBOR message
     * (`{ "eReaderKey": #6.24(bstr .cbor EReaderKey), "data": bstr }`), establishes the session,
     * decrypts the reader `DeviceRequest`, invokes [buildDeviceResponse], and returns the encrypted
     * terminal `SessionData` CBOR (`status = 20`).
     */
    fun handleIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        handoverCbor: ByteArray? = null,
        buildDeviceResponse: (deviceRequest: ByteArray) -> ByteArray,
    ): ByteArray = openIncomingSessionEstablishment(sessionEstablishmentCbor, handoverCbor).use { opened ->
        val responsePlaintext = buildDeviceResponse(opened.deviceRequest)
        try {
            opened.session.encryptDeviceResponse(responsePlaintext).encoded
        } finally {
            responsePlaintext.fill(0)
        }
    }

    companion object {
        const val DEVICE_ENGAGEMENT_VERSION = "1.0"
        const val CIPHER_SUITE = 1
        const val HANDOVER = "QR_CBOR_NULL"
        const val TRANSPORT = "BLE_GATT"

        /** ISO/IEC 18013-5 §9.1.5.1 NFC static handover CBOR: `[HandoverSelectMessage, null]`. */
        fun nfcStaticHandover(handoverSelectMessage: ByteArray): ByteArray {
            require(handoverSelectMessage.isNotEmpty()) { "HandoverSelectMessage must not be empty" }
            return CborEncoding.array(CborEncoding.bytes(handoverSelectMessage), CborEncoding.nullValue())
        }

        /** Encodes ISO/IEC 18013-5 §9.1.1.4 `SessionEstablishment` CBOR map. */
        fun encodeSessionEstablishment(
            readerSessionPublicKey: PublicKey,
            encryptedData: ByteArray,
        ): ByteArray {
            X509Certificates.requireP256(readerSessionPublicKey)
            require(encryptedData.isNotEmpty()) { "SessionEstablishment data must not be empty" }
            return CborEncoding.map(
                CborEncoding.text("eReaderKey") to tag24(CborEncoding.bytes(coseKey(readerSessionPublicKey))),
                CborEncoding.text("data") to CborEncoding.bytes(encryptedData),
            )
        }

        fun start(): WalletOwnedMdocEngagement {
            val walletKey = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val uuidBytes = ByteArray(16).also(SecureRandom()::nextBytes).apply {
                this[6] = ((this[6].toInt() and 0x0f) or 0x40).toByte()
                this[8] = ((this[8].toInt() and 0x3f) or 0x80).toByte()
            }
            val uuid = ByteBuffer.wrap(uuidBytes).let { UUID(it.long, it.long).toString() }
            val retrievalOptions = CborEncoding.map(
                CborEncoding.integer(0L) to cborBoolean(true),
                CborEncoding.integer(1L) to cborBoolean(false),
                CborEncoding.integer(10L) to CborEncoding.bytes(uuidBytes),
            )
            val eDeviceKey = tag24(CborEncoding.bytes(coseKey(walletKey.public)))
            val engagement = CborEncoding.map(
                CborEncoding.integer(0L) to CborEncoding.text(DEVICE_ENGAGEMENT_VERSION),
                CborEncoding.integer(1L) to CborEncoding.array(
                    CborEncoding.integer(CIPHER_SUITE.toLong()),
                    eDeviceKey,
                ),
                CborEncoding.integer(2L) to CborEncoding.array(
                    CborEncoding.array(
                        CborEncoding.integer(2L), // ISO device-retrieval BLE transport type
                        CborEncoding.integer(1L),
                        retrievalOptions,
                    ),
                ),
            )
            return WalletOwnedMdocEngagement(
                walletKey,
                engagement,
                eDeviceKey,
                "mdoc:${Encoding.base64Url(engagement)}",
                uuid,
            )
        }
    }
}

/** Decrypted incoming ISO/IEC 18013-5 reader request bound to its live [EstablishedMdocSession]. */
class IncomingMdocSessionRequest internal constructor(
    val session: EstablishedMdocSession,
    deviceRequest: ByteArray,
) : AutoCloseable {
    private val requestBytes = deviceRequest.copyOf()
    val deviceRequest: ByteArray get() = requestBytes.copyOf()

    override fun close() {
        requestBytes.fill(0)
        session.close()
    }
}

class MdocEncryptedSessionData internal constructor(
    encoded: ByteArray,
    ciphertextAndTag: ByteArray,
    val status: Int?,
) {
    val encoded = encoded.copyOf()
    val ciphertextAndTag = ciphertextAndTag.copyOf()
}

class EstablishedMdocSession internal constructor(
    transcript: ByteArray,
    skDevice: ByteArray,
    skReader: ByteArray,
) : AutoCloseable {
    companion object {
        const val SESSION_KEY_BITS = 256
        const val AUTHENTICATION_TAG_BITS = 128
        const val COUNTERS_START_AT = 1
        const val FINAL_SESSION_STATUS = 20

        /** ISO/IEC 18013-5 §9.1.1.5 terminal `SessionData` carrying only `status = 20` (session termination). */
        fun encodeSessionTermination(): ByteArray = CborEncoding.map(
            CborEncoding.text("status") to CborEncoding.integer(FINAL_SESSION_STATUS.toLong()),
        )
    }

    val sessionTranscript = transcript.copyOf()
    private var closed = false
    private var readerUsed = false
    private var deviceUsed = false

    init {
        require(skDevice.size == SESSION_KEY_BITS / 8 && skReader.size == SESSION_KEY_BITS / 8 &&
            !skDevice.contentEquals(skReader)) { "session keys are not distinct AES-256 keys" }
    }

    private val deviceKey = skDevice.copyOf()
    private val readerKey = skReader.copyOf()

    @Synchronized
    override fun close() {
        closed = true
        deviceKey.fill(0)
        readerKey.fill(0)
        sessionTranscript.fill(0)
    }

    /** Synthetic reader-to-wallet SessionData for the one permitted request. */
    @Synchronized
    fun encryptReaderRequest(deviceRequest: ByteArray): MdocEncryptedSessionData {
        check(!closed) { "Session is closed" }
        require(!readerUsed) { "reader SessionData counter was already consumed" }
        require(deviceRequest.isNotEmpty()) { "DeviceRequest is absent" }
        readerUsed = true
        return sessionData(readerKey, direction = 0, deviceRequest, status = null)
    }

    /** Wallet-to-reader final SessionData carrying the encrypted DeviceResponse and status 20. */
    @Synchronized
    fun encryptDeviceResponse(deviceResponse: ByteArray): MdocEncryptedSessionData {
        check(!closed) { "Session is closed" }
        require(!deviceUsed) { "device SessionData counter was already consumed" }
        require(deviceResponse.isNotEmpty()) { "DeviceResponse is absent" }
        deviceUsed = true
        return sessionData(deviceKey, direction = 1, deviceResponse, FINAL_SESSION_STATUS)
    }

    /** Decrypts the reader's AES-GCM ciphertext using SKReader (direction 0, counter 1). */
    @Synchronized
    fun decryptReaderCiphertext(ciphertextAndTag: ByteArray): ByteArray {
        check(!closed) { "Session is closed" }
        require(!readerUsed) { "reader SessionData counter was already consumed" }
        require(ciphertextAndTag.size > AUTHENTICATION_TAG_BITS / Byte.SIZE_BITS) {
            "Reader ciphertext is too short"
        }
        readerUsed = true
        return decrypt(readerKey, direction = 0, ciphertextAndTag)
    }

    /** Decrypts an incoming reader SessionData CBOR map (`{ "data": bstr }`). */
    @Synchronized
    fun decryptReaderRequest(sessionDataCbor: ByteArray): ByteArray {
        val ciphertext = extractSessionDataBytes(sessionDataCbor)
        return try {
            decryptReaderCiphertext(ciphertext)
        } finally {
            ciphertext.fill(0)
        }
    }

    /** Decrypts the holder's AES-GCM ciphertext using SKDevice (direction 1, counter 1). */
    @Synchronized
    fun decryptDeviceCiphertext(ciphertextAndTag: ByteArray): ByteArray {
        check(!closed) { "Session is closed" }
        require(!deviceUsed) { "device SessionData counter was already consumed" }
        require(ciphertextAndTag.size > AUTHENTICATION_TAG_BITS / Byte.SIZE_BITS) {
            "Device ciphertext is too short"
        }
        deviceUsed = true
        return decrypt(deviceKey, direction = 1, ciphertextAndTag)
    }

    private fun decrypt(key: ByteArray, direction: Int, ciphertextAndTag: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(direction).putInt(COUNTERS_START_AT).array()
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AUTHENTICATION_TAG_BITS, nonce))
            doFinal(ciphertextAndTag)
        }
    }

    private fun sessionData(
        key: ByteArray,
        direction: Int,
        plaintext: ByteArray,
        status: Int?,
    ): MdocEncryptedSessionData {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(direction).putInt(COUNTERS_START_AT).array()
        val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AUTHENTICATION_TAG_BITS, nonce))
            doFinal(plaintext)
        }
        val encoded = if (status == null) {
            CborEncoding.map(CborEncoding.text("data") to CborEncoding.bytes(encrypted))
        } else {
            CborEncoding.map(
                CborEncoding.text("data") to CborEncoding.bytes(encrypted),
                CborEncoding.text("status") to CborEncoding.integer(status.toLong()),
            )
        }
        return MdocEncryptedSessionData(encoded, encrypted, status)
    }
}

private class ParsedSessionEstablishment(
    val readerPublicKey: PublicKey,
    /** Exact received `EReaderKeyBytes = #6.24(bstr .cbor COSE_Key)` encoding. */
    val readerKeyBytes: ByteArray,
    val encryptedData: ByteArray,
)

private fun parseSessionEstablishment(bytes: ByteArray): ParsedSessionEstablishment {
    val cursor = MdocCborCursor(bytes)
    val count = cursor.readHead(5)
    require(count == 2) { "SessionEstablishment must be a 2-entry CBOR map" }
    var readerKeyTag24: ByteArray? = null
    var readerKeyRaw: ByteArray? = null
    var data: ByteArray? = null
    repeat(count) {
        when (val key = cursor.readText()) {
            "eReaderKey" -> {
                require(readerKeyTag24 == null) { "Duplicate eReaderKey" }
                val start = cursor.position
                cursor.expect(0xd8, 0x18)
                readerKeyTag24 = cursor.readBytes()
                readerKeyRaw = cursor.slice(start)
            }
            "data" -> {
                require(data == null) { "Duplicate data" }
                data = cursor.readBytes()
            }
            else -> throw IllegalArgumentException("Unexpected SessionEstablishment key: $key")
        }
    }
    cursor.requireEnd()
    val rawKey = requireNotNull(readerKeyTag24) { "SessionEstablishment missing eReaderKey" }
    val encrypted = requireNotNull(data) { "SessionEstablishment missing data" }
    require(encrypted.isNotEmpty()) { "SessionEstablishment data is empty" }
    return ParsedSessionEstablishment(decodeCoseP256PublicKey(rawKey), requireNotNull(readerKeyRaw), encrypted)
}

private fun extractSessionDataBytes(bytes: ByteArray): ByteArray {
    val cursor = MdocCborCursor(bytes)
    val count = cursor.readHead(5)
    require(count in 1..2) { "SessionData must be a 1..2-entry CBOR map" }
    var data: ByteArray? = null
    var sawStatus = false
    repeat(count) {
        when (val key = cursor.readText()) {
            "data" -> {
                require(data == null) { "Duplicate SessionData data" }
                data = cursor.readBytes()
            }
            "status" -> {
                require(!sawStatus) { "Duplicate SessionData status" }
                sawStatus = true
                cursor.readHead(0)
            }
            else -> throw IllegalArgumentException("Unexpected SessionData key: $key")
        }
    }
    cursor.requireEnd()
    return requireNotNull(data) { "SessionData missing data" }
}

private fun decodeCoseP256PublicKey(coseBytes: ByteArray): PublicKey {
    val cursor = MdocCborCursor(coseBytes)
    val count = cursor.readHead(5)
    require(count in 4..6) { "COSE_Key must have 4 to 6 entries" }
    var kty: Int? = null
    var crv: Int? = null
    var x: ByteArray? = null
    var y: ByteArray? = null
    val seen = HashSet<Int>()
    repeat(count) {
        val key = cursor.readInt()
        require(seen.add(key)) { "Duplicate COSE_Key parameter: $key" }
        when (key) {
            1 -> kty = cursor.readInt()
            -1 -> crv = cursor.readInt()
            -2 -> x = cursor.readBytes()
            -3 -> y = cursor.readBytes()
            2 -> cursor.readBytes() // kid
            3 -> cursor.readInt() // alg
            else -> throw IllegalArgumentException("Unexpected COSE_Key parameter: $key")
        }
    }
    cursor.requireEnd()
    require(kty == 2 && crv == 1) { "COSE_Key must be EC2 P-256" }
    val xBytes = requireNotNull(x)
    val yBytes = requireNotNull(y)
    require(xBytes.size == 32 && yBytes.size == 32) { "P-256 coordinates must be 32 bytes" }
    val params = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(ECParameterSpec::class.java)
    }
    return KeyFactory.getInstance("EC").generatePublic(
        ECPublicKeySpec(ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes)), params),
    )
}

private class MdocCborCursor(private val source: ByteArray) {
    private var offset = 0

    val position: Int get() = offset

    fun slice(from: Int): ByteArray = source.copyOfRange(from, offset)

    fun expect(vararg bytes: Int) {
        bytes.forEach { require(next() == it) { "Unexpected CBOR byte" } }
    }

    fun readBytes(): ByteArray = read(readHead(2))

    fun readText(): String = read(readHead(3)).toString(Charsets.UTF_8)

    fun readInt(): Int = if (peek() ushr 5 == 0) readHead(0) else -1 - readHead(1)

    fun readHead(major: Int): Int {
        val head = next()
        require(head ushr 5 == major) { "Unexpected CBOR major type" }
        return when (val ai = head and 0x1f) {
            in 0..23 -> ai
            24 -> next().also { require(it >= 24) { "Non-canonical CBOR length" } }
            25 -> ((next() shl 8) or next()).also { require(it >= 256) { "Non-canonical CBOR length" } }
            26 -> {
                val len = ((next().toLong() shl 24) or (next().toLong() shl 16) or (next().toLong() shl 8) or next().toLong())
                require(len in 65536L..Int.MAX_VALUE.toLong()) { "CBOR length out of bounds" }
                len.toInt()
            }
            else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
        }
    }

    fun requireEnd() {
        require(offset == source.size) { "Trailing CBOR bytes" }
    }

    private fun read(length: Int): ByteArray {
        require(length >= 0 && length <= source.size - offset) { "Truncated CBOR value" }
        return source.copyOfRange(offset, offset + length).also { offset += length }
    }

    private fun peek(): Int {
        require(offset < source.size) { "Unexpected end of CBOR input" }
        return source[offset].toInt() and 0xff
    }

    private fun next(): Int = peek().also { offset++ }
}

private fun coseKey(publicKey: PublicKey): ByteArray {
    X509Certificates.requireP256(publicKey)
    val ec = publicKey as ECPublicKey
    fun fixed(value: java.math.BigInteger): ByteArray {
        val raw = value.toByteArray()
        val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
        require(unsigned.size <= 32)
        return ByteArray(32 - unsigned.size) + unsigned
    }
    return CborEncoding.map(
        CborEncoding.integer(1L) to CborEncoding.integer(2L),
        CborEncoding.integer(-1L) to CborEncoding.integer(1L),
        CborEncoding.integer(-2L) to CborEncoding.bytes(fixed(ec.w.affineX)),
        CborEncoding.integer(-3L) to CborEncoding.bytes(fixed(ec.w.affineY)),
    )
}

private fun tag24(value: ByteArray): ByteArray = byteArrayOf(0xd8.toByte(), 0x18) + value
private fun cborBoolean(value: Boolean): ByteArray = byteArrayOf(if (value) 0xf5.toByte() else 0xf4.toByte())

private fun hkdfSha256(inputKey: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
    val extract = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(salt, "HmacSHA256"))
        doFinal(inputKey)
    }
    return try {
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(extract, "HmacSHA256"))
            doFinal(info + byteArrayOf(1))
        }
    } finally {
        extract.fill(0)
    }
}

class DeviceAuthenticationKey private constructor(private val keyPair: KeyPair) {
    val publicKey: PublicKey get() = keyPair.public

    fun sign(deviceAuthenticationBytes: ByteArray): ByteArray = CoseSign1.signDetached(keyPair.private, deviceAuthenticationBytes)

    companion object {
        fun generate(): DeviceAuthenticationKey = DeviceAuthenticationKey(
            java.security.KeyPairGenerator.getInstance("EC").run {
                initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            },
        )

        internal fun fromKeyPair(keyPair: KeyPair): DeviceAuthenticationKey = DeviceAuthenticationKey(keyPair)
    }
}

data class ProximityPresentationRequest(
    val sessionBinding: ProximitySessionBinding,
    val readerBinding: HolderReaderBinding,
    val readerAuthenticationBytes: ByteArray,
    val detachedReaderAuthCoseSign1: ByteArray,
    val acceptedRpAccessRoot: X509Certificate,
    val deviceAuthenticationBytes: ByteArray,
    val transport: ProximityTransport,
    val documentType: String,
    val namespace: String,
    val requestedAttributes: Set<String>,
    val intentToRetain: Boolean,
    val roundTrips: Int,
    val roundTripMillis: Long,
    val releaseMillis: Long,
    val requestedDeviceResponseStatus: Int,
    val requestedFinalSessionStatus: Int,
)

data class ProximityResponseSnapshot(
    val documentType: String,
    val disclosedAttributes: Set<String>,
    val deviceResponseStatus: Int,
    val finalSessionStatus: Int,
    val readerAuthTranscriptDigest: String,
    val deviceSignatureCoseSign1: ByteArray,
)

class ProximityPresentationClient {
    companion object {
        const val DEVICE_RESPONSE_STATUS = 0
        const val FINAL_SESSION_STATUS = 20
        const val MINIMUM_RELEASE_MILLIS = 5_000L
        const val MAXIMUM_RELEASE_MILLIS = 5_100L
        const val MAXIMUM_ROUND_TRIP_MILLIS = 30_000L
    }

    private var terminal = false

    fun respond(
        request: ProximityPresentationRequest,
        cache: LocalDisclosureCache,
        authorization: DisclosureAuthorization,
        pool: ProofOfAgeGenerationStore,
        ordinal: Int,
        trustedNow: Long,
        deviceAuthenticationKey: DeviceAuthenticationKey,
    ): ProximityResponseSnapshot {
        require(!terminal) { "proximity presentation permits only one round trip" }
        require(request.transport == ProximityTransport.QR_BLE_GATT) { "proximity transport downgrade is prohibited" }
        require(request.documentType == DisclosureMinimizer.AGE_DOCUMENT_TYPE &&
            request.namespace == DisclosureMinimizer.AGE_DOCUMENT_TYPE) { "wrong proof-of-age document type or namespace" }
        require(request.requestedAttributes == setOf(DisclosureMinimizer.AGE_ATTRIBUTE)) { "proximity request is not minimal" }
        require(!request.intentToRetain) { "proximity retention intent is prohibited" }
        require(request.roundTrips == 1) { "proximity presentation permits one request and response" }
        require(request.roundTripMillis in 0..MAXIMUM_ROUND_TRIP_MILLIS) { "proximity round trip exceeded 30 seconds" }
        require(request.releaseMillis in MINIMUM_RELEASE_MILLIS..MAXIMUM_RELEASE_MILLIS) {
            "proximity release is outside 5000..5100 ms"
        }
        require(request.requestedDeviceResponseStatus == DEVICE_RESPONSE_STATUS &&
            request.requestedFinalSessionStatus == FINAL_SESSION_STATUS) { "wrong proximity termination status" }
        require(request.deviceAuthenticationBytes.isNotEmpty()) { "DeviceAuthentication bytes are absent" }
        require(deviceAuthenticationKey.publicKey.encoded.contentEquals(request.sessionBinding.credentialDeviceAuthPublicKey.encoded)) {
            "DeviceAuthentication signer is not the credential target key"
        }

        val readerAuth = HolderReaderAuthVerifier.verify(
            request.readerBinding,
            request.readerAuthenticationBytes,
            request.detachedReaderAuthCoseSign1,
            request.sessionBinding.readerLeafCertificate,
            request.acceptedRpAccessRoot,
        )
        val disclosure = DisclosureMinimizer.authorize(
            cache,
            request.requestedAttributes,
            setOf(DisclosureMinimizer.AGE_ATTRIBUTE),
            authorization,
            trustedNow,
        )
        require((disclosure.attributes[DisclosureMinimizer.AGE_ATTRIBUTE] as BooleanDisclosureValue).value) {
            "age_over_18 false cannot be disclosed as success"
        }
        val deviceSignature = deviceAuthenticationKey.sign(request.deviceAuthenticationBytes)
        require(CoseSign1.verifyDetached(
            request.sessionBinding.credentialDeviceAuthPublicKey,
            request.deviceAuthenticationBytes,
            deviceSignature,
        )) { "DeviceSignature COSE_Sign1 verification failed" }
        pool.reserve(ordinal)
        pool.beginConsuming(ordinal)
        terminal = true
        pool.crashRecovery(ordinal)
        return ProximityResponseSnapshot(
            request.documentType,
            disclosure.attributes.keys,
            DEVICE_RESPONSE_STATUS,
            FINAL_SESSION_STATUS,
            readerAuth.transcriptDigest,
            deviceSignature,
        )
    }
}
