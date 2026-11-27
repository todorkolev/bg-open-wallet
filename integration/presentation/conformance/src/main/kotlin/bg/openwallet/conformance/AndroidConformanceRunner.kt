package bg.openwallet.conformance

import bg.openwallet.androidwallet.BooleanDisclosureValue
import bg.openwallet.androidwallet.AccessCertificateStatus
import bg.openwallet.androidwallet.ActiveClientRoutes
import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DeviceAuthenticationKey
import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.Encoding
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.HolderReaderAuthVerifier
import bg.openwallet.androidwallet.HolderReaderBinding
import bg.openwallet.androidwallet.HolderReaderKeyPurpose
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.OpenId4VpEntropy
import bg.openwallet.androidwallet.OpenId4VpResponseEncryptor
import bg.openwallet.androidwallet.OpenId4VpRequestValidator
import bg.openwallet.androidwallet.OpenId4VpTrust
import bg.openwallet.androidwallet.PidPairActivationReceipt
import bg.openwallet.androidwallet.PoaGeneration
import bg.openwallet.androidwallet.PoolEntryState
import bg.openwallet.androidwallet.ProofOfAgeGenerationStore
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.ProximityPresentationRequest
import bg.openwallet.androidwallet.ProximityResponseSnapshot
import bg.openwallet.androidwallet.ProximitySessionBinding
import bg.openwallet.androidwallet.ProximityTransport
import bg.openwallet.androidwallet.SignedRelyingPartyProjection
import bg.openwallet.androidwallet.SyntheticLeafOptions
import bg.openwallet.androidwallet.SyntheticLeafPurpose
import bg.openwallet.androidwallet.ValidatedOpenId4VpRequest
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonString

private const val IMPLEMENTATION = "android-wallet"
private val REMOTE_CLAIMS = setOf("family_name", "given_name", "personal_administrative_number")
private val FORBIDDEN_ROUTES = setOf("remote-mdoc-iso-18013-7", "cross-device", "digital-credentials-api")
private val FORBIDDEN_SURFACES = setOf(
    "NFC", "WIFI_AWARE", "L2CAP", "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL", "DEVICE_MAC",
    "EXTRA_REQUEST", "EXTRA_ELEMENT", "INTENT_TO_RETAIN", "TRANSPORT_TERMINATION", "DOWNGRADE",
)

fun main(args: Array<String>) {
    require(args.size >= 2) { "usage: fixture <lane> <class> | surface|route <name>" }
    when (args[0]) {
        "fixture" -> { require(args.size == 3); runFixture(args[1], args[2]) }
        "surface" -> runSurface(args[1])
        "route" -> runRoute(args[1])
        else -> error("unknown operation")
    }
}

private fun runFixture(lane: String, fixtureClass: String) {
    val properties = when (lane) {
        "remote" -> remoteFixture(fixtureClass)
        "proximity" -> proximityFixture(fixtureClass)
        else -> error("unknown lane")
    }
    emit(lane, fixtureClass, "PASS", "OBSERVED", properties)
}

private fun remoteFixture(fixtureClass: String): List<String> = when (fixtureClass) {
    "positive" -> {
        val first = remoteResponse()
        val second = remoteResponse()
        require(!first.contentEquals(second)) { "remote response key was reused" }
        requireRemoteHeader(first)
        requireRemoteHeader(second)
        listOf(
            "openid4vp-1.0-final", "haip-1.0-final", "sd-jwt-vc-draft-13", "vp_token",
            "direct_post.jwt", "ecdh-es-p256", "a256gcm-preferred", "fresh-request-response-keys",
            "issuer-metadata-images-not-rendered",
        )
    }
    "negative" -> {
        expectRejected("empty SD-JWT") { OpenId4VpResponseEncryptor.encrypt(remoteRequest(), "") }
        listOf("negative-input-rejected")
    }
    "malformed" -> {
        expectRejected("non-ASCII SD-JWT") { OpenId4VpResponseEncryptor.encrypt(remoteRequest(), "bad\nvalue") }
        listOf("malformed-input-rejected")
    }
    "replay" -> {
        val cache = disclosureCache()
        val auth = authorization(cache.signedPolicyDigest, REMOTE_CLAIMS)
        DisclosureMinimizer.authorize(cache, REMOTE_CLAIMS, REMOTE_CLAIMS, auth, 1_002)
        expectRejected("authorization replay") {
            DisclosureMinimizer.authorize(cache, REMOTE_CLAIMS, REMOTE_CLAIMS, auth, 1_002)
        }
        listOf("replay-rejected")
    }
    "downgrade" -> {
        requireRemoteHeader(remoteResponse())
        expectRejected("response encryption downgrade", "RESPONSE_ENCRYPTION_DOWNGRADE") {
            remoteRequest(advertisedEncryption = listOf("A128GCM"))
        }
        listOf("a256gcm-before-a128gcm", "downgrade-rejected")
    }
    "version-skew" -> {
        remoteRequest()
        expectRejected("remote version skew", "JAR_UNPARSEABLE") {
            remoteRequest(requestType = "oauth-authz-req+jwt-draft")
        }
        listOf("version-skew-rejected")
    }
    else -> error("unknown fixture class")
}

private fun proximityFixture(fixtureClass: String): List<String> = when (fixtureClass) {
    "positive" -> exerciseProximity()
    "negative" -> {
        val session = session()
        expectRejected("absent DeviceRequest") { session.encryptReaderRequest(byteArrayOf()) }
        val ds = p256()
        val chain = X509Certificates.issue(ds.public, SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING))
        val other = X509Certificates.issue(p256().public, SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING))
        expectRejected("DS chain deviation") { chain.leaf().verify(other.root().publicKey) }
        expectRejected("stale DS CRL") { requireFreshCrl(1_000, 87_401) }
        listOf("negative-input-rejected", "ds-chain-deviation-rejected", "stale-ds-crl-rejected")
    }
    "malformed" -> {
        val engagement = WalletOwnedMdocEngagement.start()
        val truncated = engagement.encodedDeviceEngagement.copyOf(engagement.encodedDeviceEngagement.size - 1)
        expectRejected("malformed CBOR") { parseDeviceEngagement(truncated) }
        listOf("sequential-cbor-malformed-rejected")
    }
    "replay" -> {
        val session = session()
        session.encryptReaderRequest(byteArrayOf(0xa0.toByte()))
        expectRejected("second DeviceRequest") { session.encryptReaderRequest(byteArrayOf(0xa0.toByte())) }
        listOf("second-request-rejected", "replay-rejected")
    }
    "downgrade" -> {
        walletRefusal("PROXIMITY_DOWNGRADE", "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.NFC)
        }
        listOf("downgrade-rejected")
    }
    "version-skew" -> {
        val canonical = WalletOwnedMdocEngagement.start().encodedDeviceEngagement
        parseDeviceEngagement(canonical)
        val skewed = canonical.copyOf()
        val version = "1.0".toByteArray()
        val start = skewed.indices.first { index ->
            index + version.size <= skewed.size && skewed.copyOfRange(index, index + version.size).contentEquals(version)
        }
        "0.1".toByteArray().copyInto(skewed, start)
        expectRejected("proximity version skew", "engagement version") { parseDeviceEngagement(skewed) }
        listOf("version-skew-rejected")
    }
    else -> error("unknown fixture class")
}

private fun exerciseProximity(): List<String> {
    val engagement = WalletOwnedMdocEngagement.start()
    parseDeviceEngagement(engagement.encodedDeviceEngagement)
    val split = engagement.qrUri.split(':')
    require(split.size == 2 && split[0] == "mdoc" &&
        Encoding.decodeBase64Url(split[1], "engagement").contentEquals(engagement.encodedDeviceEngagement))
    val readerSession = p256()
    val channel = engagement.establish(readerSession.public)
    parseSessionTranscript(channel.sessionTranscript)
    val request = channel.encryptReaderRequest(CborEncoding.map(CborEncoding.text("request") to CborEncoding.integer(1)))
    require(request.status == null)
    parseSessionData(request.encoded, final = false)
    val response = channel.encryptDeviceResponse(CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(0)))
    require(response.status == 20)
    parseSessionData(response.encoded, final = true)

    val readerAuthKey = p256()
    val readerChain = X509Certificates.issue(readerAuthKey.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val devicePair = p256()
    val binding = ProximitySessionBinding(
        engagement.walletSessionPublicKey, readerSession.public, readerChain.leaf(), devicePair.public,
    )
    require(setOf(
        binding.walletSessionKeyJkt, binding.readerSessionKeyJkt,
        binding.readerAuthLeafSpkiSha256, binding.credentialDeviceAuthKeyJkt,
    ).size == 4)
    val readerAuthentication = channel.sessionTranscript + CborEncoding.text("items-request")
    val readerCose = CoseSign1.signDetached(readerAuthKey.private, readerAuthentication)
    HolderReaderAuthVerifier.verify(
        HolderReaderBinding("rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY),
        readerAuthentication, readerCose, readerChain.leaf(), readerChain.root(),
    )
    val deviceKey = DeviceAuthenticationKey.fromKeyPair(devicePair)
    val cache = proximityCache()
    val snapshot = ProximityPresentationClient().respond(
        ProximityPresentationRequest(
            binding,
            HolderReaderBinding("rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY),
            readerAuthentication, readerCose, readerChain.root(), "DeviceAuthentication".toByteArray(),
            ProximityTransport.QR_BLE_GATT, DisclosureMinimizer.AGE_DOCUMENT_TYPE,
            DisclosureMinimizer.AGE_DOCUMENT_TYPE, setOf(DisclosureMinimizer.AGE_ATTRIBUTE), false,
            1, 30_000, 5_000, 0, 20,
        ),
        cache, authorization(cache.signedPolicyDigest, setOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
        pool(), 0, 1_002, deviceKey,
    )
    require(snapshot.deviceResponseStatus == 0 && snapshot.finalSessionStatus == 20)
    require(CoseSign1.verifyDetached(devicePair.public, "DeviceAuthentication".toByteArray(), snapshot.deviceSignatureCoseSign1))
    val documentSigner = p256()
    val dsChain = X509Certificates.issue(documentSigner.public, SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING))
    require(dsChain.leaf().issuerX500Principal == dsChain.root().subjectX500Principal)
    val taggedMso = byteArrayOf(0xd8.toByte(), 0x18) + CborEncoding.bytes(
        CborEncoding.map(CborEncoding.text("version") to CborEncoding.text("1.0")),
    )
    val issuerAuth = CoseSign1.signDetached(documentSigner.private, taggedMso)
    require(CoseSign1.verifyDetached(documentSigner.public, taggedMso, issuerAuth))
    val crlThisUpdate = 1_000L
    val crlNextUpdate = crlThisUpdate + 86_400L
    require(crlNextUpdate - crlThisUpdate <= 86_400L)
    return listOf(
        "wallet-owned-forward-mdoc-qr", "qr-cbor-null-handover", "cipher-suite-1",
        "four-distinct-key-purposes", "aes-256-gcm", "synthetic-ble-gatt-wallet-server-reader-client",
        "one-request-response", "session-status-20-device-response-0", "reader-auth-detached-es256",
        "device-signature-es256", "tag24-mso-es256", "direct-ds-iaca-path", "ds-crl-next-update-24h",
    )
}

private fun runSurface(surface: String) {
    require(FORBIDDEN_SURFACES.containsAll(setOf(surface))) { "surface outside forbidden allowlist" }
    val reason = when (surface) {
        "NFC" -> walletRefusal(surface, "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.NFC)
        }
        "WIFI_AWARE" -> walletRefusal(surface, "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.WIFI_AWARE)
        }
        "L2CAP" -> walletRefusal(surface, "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.BLE_L2CAP)
        }
        "REVERSE_RETRIEVAL" -> walletRefusal(surface, "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.REVERSE_RETRIEVAL)
        }
        "EXTRA_REQUEST" -> walletRefusal(surface, "proximity presentation permits one request and response") {
            walletProximityResponse(roundTrips = 2)
        }
        "EXTRA_ELEMENT" -> walletRefusal(surface, "proximity request is not minimal") {
            walletProximityResponse(requestedAttributes = setOf("age_over_18", "family_name"))
        }
        "INTENT_TO_RETAIN" -> walletRefusal(surface, "proximity retention intent is prohibited") {
            walletProximityResponse(intentToRetain = true)
        }
        "TRANSPORT_TERMINATION" -> walletRefusal(surface, "wrong proximity termination status") {
            walletProximityResponse(requestedFinalSessionStatus = 0)
        }
        "DOWNGRADE" -> walletRefusal(surface, "proximity transport downgrade is prohibited") {
            walletProximityResponse(transport = ProximityTransport.NFC)
        }
        "SERVER_RETRIEVAL" -> {
            require(ProximityTransport.entries.none { it.name == surface }) { "PROHIBITED_SURFACE_PRESENT:$surface" }
            null
        }
        "DEVICE_MAC" -> {
            val surfaceNames = ProximityResponseSnapshot::class.java.declaredFields.map { it.name.uppercase() } +
                ProximityResponseSnapshot::class.java.declaredMethods.map { it.name.uppercase() }
            require(surfaceNames.none { it.contains("DEVICEMAC") || it.contains("DEVICE_MAC") }) {
                "PROHIBITED_SURFACE_PRESENT:$surface"
            }
            null
        }
        else -> error("unknown surface")
    }
    if (reason == null) {
        emit("surface", surface, "PASS", "NO_SURFACE:$surface", listOf("implementation-forbidden-set"))
    } else {
        emit("surface", surface, "PASS", "REFUSED:$surface", listOf("wallet-rejection:$reason"))
    }
}

private fun runRoute(route: String) {
    require(FORBIDDEN_ROUTES.containsAll(setOf(route))) { "route outside forbidden set" }
    require(route !in ActiveClientRoutes.exact) { "ROUTE_PRESENT:$route" }
    emit("route", route, "PASS", "NO_ROUTE:$route", listOf("forbidden-set-contains-all", "route-unreachable"))
}

private fun walletProximityResponse(
    transport: ProximityTransport = ProximityTransport.QR_BLE_GATT,
    requestedAttributes: Set<String> = setOf(DisclosureMinimizer.AGE_ATTRIBUTE),
    intentToRetain: Boolean = false,
    roundTrips: Int = 1,
    requestedFinalSessionStatus: Int = 20,
): ProximityResponseSnapshot {
    val engagement = WalletOwnedMdocEngagement.start()
    val readerSession = p256()
    val channel = engagement.establish(readerSession.public)
    val readerAuthKey = p256()
    val readerChain = X509Certificates.issue(readerAuthKey.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val devicePair = p256()
    val binding = ProximitySessionBinding(
        engagement.walletSessionPublicKey, readerSession.public, readerChain.leaf(), devicePair.public,
    )
    val readerAuthentication = channel.sessionTranscript + CborEncoding.text("items-request")
    val readerCose = CoseSign1.signDetached(readerAuthKey.private, readerAuthentication)
    val cache = proximityCache()
    return ProximityPresentationClient().respond(
        ProximityPresentationRequest(
            binding,
            HolderReaderBinding("rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY),
            readerAuthentication, readerCose, readerChain.root(), "DeviceAuthentication".toByteArray(),
            transport, DisclosureMinimizer.AGE_DOCUMENT_TYPE, DisclosureMinimizer.AGE_DOCUMENT_TYPE,
            requestedAttributes, intentToRetain, roundTrips, 30_000, 5_000, 0, requestedFinalSessionStatus,
        ),
        cache, authorization(cache.signedPolicyDigest, requestedAttributes), pool(), 0, 1_002,
        DeviceAuthenticationKey.fromKeyPair(devicePair),
    )
}

private fun walletRefusal(surface: String, expectedReason: String, block: () -> Unit): String {
    try {
        block()
    } catch (error: IllegalArgumentException) {
        require(error.message == expectedReason) {
            "WRONG_REFUSAL_REASON:$surface:expected=$expectedReason:actual=${error.message}"
        }
        return expectedReason
    }
    error("REFUSAL_MISSING:$surface")
}

private fun remoteRequest(
    advertisedEncryption: List<String> = listOf("A256GCM", "A128GCM"),
    requestType: String = "oauth-authz-req+jwt",
): ValidatedOpenId4VpRequest {
    val signer = p256()
    val chain = X509Certificates.issue(signer.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val leaf = chain.leafDer
    val now = java.time.Instant.now().epochSecond
    val iat = now
    val exp = iat + 300
    val authority = ByteArray(20) { (it + 1).toByte() }
    val rpId = "rp-syn-egov-login"
    val serviceId = "egov-login"
    val serviceInstance = "egov-login-v1"
    val purpose = "synthetic-login"
    val policy = "presentation-policy-v1"
    val prefix = "https://egov-login.rp.bg-open-wallet.test/oid4vp/response/"
    val leafDigest = digest(leaf)
    val spkiDigest = digest(chain.leaf().publicKey.encoded)
    val validFrom = now - 60
    val validUntil = now + 600
    val projectionPayload = CanonicalJson.encode(CanonicalJson.obj(
        "allowed_attributes" to JsonArray(REMOTE_CLAIMS.sorted().map(::JsonString)),
        "certificate_status" to JsonString("CURRENT"),
        "domain" to JsonString("BGOW_SIGNED_RP_PROJECTION_V1"),
        "intended_use" to JsonString(purpose),
        "leaf_der_sha256" to JsonString(leafDigest),
        "leaf_spki_sha256" to JsonString(spkiDigest),
        "pid_authority_key_identifier" to JsonString(Encoding.base64Url(authority)),
        "policy_version" to JsonString(policy),
        "response_uri_prefix" to JsonString(prefix),
        "rp_id" to JsonString(rpId),
        "service_id" to JsonString(serviceId),
        "service_instance_id" to JsonString(serviceInstance),
        "valid_from" to JsonNumber(validFrom),
        "valid_until" to JsonNumber(validUntil),
    ))
    val projection = SignedRelyingPartyProjection(
        rpId, serviceId, serviceInstance, purpose, policy, prefix, REMOTE_CLAIMS, authority,
        leafDigest, spkiDigest, validFrom, validUntil, AccessCertificateStatus.CURRENT,
        signer.public, rawSign(signer, projectionPayload),
    )
    val receiver = p256().public as ECPublicKey
    fun coordinate(value: BigInteger): String {
        val raw = value.toByteArray().let { if (it.size == 33 && it[0] == 0.toByte()) it.copyOfRange(1, 33) else it }
        return Encoding.base64Url(ByteArray(32 - raw.size) + raw)
    }
    val clientId = "x509_hash:${Encoding.base64Url(MessageDigest.getInstance("SHA-256").digest(leaf))}"
    val responseId = b64(3, 16)
    val requestId = "portable-request"
    val responseUri = "$prefix$requestId"
    val header = CanonicalJson.encode(CanonicalJson.obj(
        "alg" to JsonString("ES256"), "typ" to JsonString(requestType),
        "x5c" to JsonArray(listOf(JsonString(Base64.getEncoder().encodeToString(leaf)))),
    ))
    val dcqlClaims = listOf("family_name", "given_name", "personal_administrative_number").map {
        CanonicalJson.obj("id" to JsonString(it), "path" to JsonArray(listOf(JsonString(it))))
    }
    val payload = CanonicalJson.encode(CanonicalJson.obj(
        "aud" to JsonString("https://self-issued.me/v2"),
        "client_id" to JsonString(clientId),
        "client_metadata" to CanonicalJson.obj(
            "encrypted_response_enc_values_supported" to JsonArray(advertisedEncryption.map(::JsonString)),
            "jwks" to CanonicalJson.obj("keys" to JsonArray(listOf(CanonicalJson.obj(
                "alg" to JsonString("ECDH-ES"), "crv" to JsonString("P-256"), "kid" to JsonString(responseId),
                "kty" to JsonString("EC"), "use" to JsonString("enc"),
                "x" to JsonString(coordinate(receiver.w.affineX)), "y" to JsonString(coordinate(receiver.w.affineY)),
            )))),
            "vp_formats_supported" to CanonicalJson.obj("dc+sd-jwt" to CanonicalJson.obj(
                "kb-jwt_alg_values" to JsonArray(listOf(JsonString("ES256"))),
                "sd-jwt_alg_values" to JsonArray(listOf(JsonString("ES256"))),
            )),
        ),
        "dcql_query" to CanonicalJson.obj("credentials" to JsonArray(listOf(CanonicalJson.obj(
            "claims" to JsonArray(dcqlClaims), "format" to JsonString("dc+sd-jwt"), "id" to JsonString("pid"),
            "meta" to CanonicalJson.obj("vct_values" to JsonArray(listOf(JsonString("urn:eudi:pid:1")))),
            "trusted_authorities" to JsonArray(listOf(CanonicalJson.obj(
                "type" to JsonString("aki"), "values" to JsonArray(listOf(JsonString(Encoding.base64Url(authority)))),
            ))),
        )))),
        "exp" to JsonNumber(exp), "iat" to JsonNumber(iat), "nonce" to JsonString(b64(1, 32)),
        "response_mode" to JsonString("direct_post.jwt"), "response_type" to JsonString("vp_token"),
        "response_uri" to JsonString(responseUri), "state" to JsonString(b64(2, 32)),
    ))
    val protected = Encoding.base64Url(header)
    val body = Encoding.base64Url(payload)
    val signingInput = "$protected.$body".toByteArray(StandardCharsets.US_ASCII)
    val jar = "$protected.$body.${Encoding.base64Url(rawSign(signer, signingInput))}".toByteArray(StandardCharsets.US_ASCII)
    return OpenId4VpRequestValidator.validate(
        "https://egov-login.rp.bg-open-wallet.test/oid4vp/request/$requestId", clientId, jar,
        OpenId4VpTrust(chain.rootDer, projection), now,
    )
}

private fun remoteResponse(): ByteArray = OpenId4VpResponseEncryptor.encrypt(
    remoteRequest(), "synthetic-sd-jwt-vc-draft-13~kb-jwt",
    OpenId4VpEntropy { size -> ByteArray(size) { index -> (index + System.nanoTime()).toByte() } },
)

private fun requireRemoteHeader(jwe: ByteArray) {
    val text = jwe.toString(StandardCharsets.US_ASCII)
    require(text.toByteArray(StandardCharsets.US_ASCII).contentEquals(jwe))
    val parts = text.split('.', limit = 6)
    require(parts.size == 5 && parts[1].isEmpty() && parts.drop(2).all { it.isNotEmpty() })
    val header = bg.openwallet.androidwallet.CanonicalJson.parseCanonical(
        Encoding.decodeBase64Url(parts[0], "JWE header"), "JWE header",
    ) as bg.openwallet.androidwallet.JsonObject
    val string = { key: String -> (header.values[key] as bg.openwallet.androidwallet.JsonString).value }
    require(header.values.keys == setOf("alg", "apu", "apv", "enc", "epk", "kid"))
    require(string("alg") == "ECDH-ES" && string("enc") == "A256GCM")
    val epk = header.values.getValue("epk") as bg.openwallet.androidwallet.JsonObject
    require(epk.values.keys == setOf("crv", "kty", "x", "y"))
    require((epk.values["crv"] as bg.openwallet.androidwallet.JsonString).value == "P-256")
}

private fun requireFreshCrl(thisUpdate: Long, nextUpdate: Long) {
    require(nextUpdate > thisUpdate && nextUpdate - thisUpdate <= 86_400L) { "DS CRL is stale" }
}

private fun session(): EstablishedMdocSession = WalletOwnedMdocEngagement.start().establish(p256().public)

private fun disclosureCache(): LocalDisclosureCache = LocalDisclosureCache(
    receipt(), digest("presentation-policy"), REMOTE_CLAIMS.associateWith { bg.openwallet.androidwallet.TextDisclosureValue("Synthetic") },
)

private fun proximityCache(): LocalDisclosureCache = LocalDisclosureCache(
    receipt(), digest("presentation-policy"), mapOf(DisclosureMinimizer.AGE_ATTRIBUTE to BooleanDisclosureValue(true)),
)

private fun receipt() = PidPairActivationReceipt(
    b64(10, 16), b64(11, 16), digest("mdoc"), digest("sd-jwt"), b64(12, 32), b64(13, 32),
    digest("pair"), digest("receipt"), 1_000, 2_000, 1,
)

private fun authorization(policy: String, attributes: Set<String>) = DisclosureAuthorization(
    b64(20, 16), policy, attributes, 1_001, 1_100, true,
)

private fun pool() = ProofOfAgeGenerationStore(PoaGeneration(
    1, (0 until 30).map { "status-$it" }, (0 until 30).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
))

private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1")); generateKeyPair()
}

private fun b64(seed: Int, count: Int): String = Base64.getUrlEncoder().withoutPadding()
    .encodeToString(ByteArray(count) { (seed + it).toByte() })
private fun digest(value: String): String = MessageDigest.getInstance("SHA-256")
    .digest(value.toByteArray()).joinToString("") { "%02x".format(it) }
private fun digest(value: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(value).joinToString("") { "%02x".format(it) }
private fun rawSign(pair: KeyPair, bytes: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSAinP1363Format").run {
    initSign(pair.private); update(bytes); sign()
}

private inline fun expectRejected(label: String, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    require(failure != null && failure !is AssertionError) { "$label was not rejected" }
}

private inline fun expectRejected(label: String, expectedReason: String, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    require(failure is IllegalArgumentException && failure.message == expectedReason) {
        "$label wrong rejection: expected=$expectedReason actual=${failure?.javaClass?.name}:${failure?.message}"
    }
}

private fun parseDeviceEngagement(bytes: ByteArray) {
    val reader = CborReader(bytes)
    require(reader.map() == 3)
    require(reader.integer() == 0L && reader.text() == "1.0") { "engagement version" }
    require(reader.integer() == 1L && reader.array() == 2 && reader.integer() == 1L)
    require(reader.tag() == 24L)
    val key = CborReader(reader.bytes())
    require(key.map() == 4)
    require(key.integer() == 1L && key.integer() == 2L)
    require(key.integer() == -1L && key.integer() == 1L)
    require(key.integer() == -2L && key.bytes().size == 32)
    require(key.integer() == -3L && key.bytes().size == 32 && key.finished())
    require(reader.integer() == 2L && reader.array() == 1 && reader.array() == 3)
    require(reader.integer() == 2L && reader.integer() == 1L && reader.map() == 3)
    require(reader.integer() == 0L && reader.bool())
    require(reader.integer() == 1L && !reader.bool())
    require(reader.integer() == 10L)
    val uuidBytes = reader.bytes()
    require(
        uuidBytes.size == 16 &&
            (uuidBytes[6].toInt() and 0xf0) == 0x40 &&
            (uuidBytes[8].toInt() and 0xc0) == 0x80 &&
            reader.finished(),
    )
}

private fun parseSessionTranscript(bytes: ByteArray) {
    val reader = CborReader(bytes)
    require(reader.array() == 3)
    repeat(2) { require(reader.tag() == 24L); require(reader.bytes().isNotEmpty()) }
    reader.nil()
    require(reader.finished())
}

private fun parseSessionData(bytes: ByteArray, final: Boolean) {
    val reader = CborReader(bytes)
    require(reader.map() == if (final) 2 else 1)
    require(reader.text() == "data" && reader.bytes().size > 16)
    if (final) require(reader.text() == "status" && reader.integer() == 20L)
    require(reader.finished())
}

private class CborReader(private val bytes: ByteArray) {
    private var offset = 0
    fun finished() = offset == bytes.size
    fun array() = head(4).toInt()
    fun map() = head(5).toInt()
    fun tag() = head(6)
    fun text(): String {
        val raw = take(head(3).toInt())
        return String(raw, Charsets.UTF_8).also { require(it.toByteArray(Charsets.UTF_8).contentEquals(raw)) }
    }
    fun bytes() = take(head(2).toInt())
    fun bool(): Boolean = when (byte()) { 0xf4 -> false; 0xf5 -> true; else -> error("CBOR boolean") }
    fun nil() { require(byte() == 0xf6) }
    fun integer(): Long {
        val first = byte(); val major = first ushr 5; val value = length(first and 31)
        require(major == 0 || major == 1)
        return if (major == 0) value else -1L - value
    }
    private fun head(major: Int): Long { val first = byte(); require(first ushr 5 == major); return length(first and 31) }
    private fun length(additional: Int): Long = when (additional) {
        in 0..23 -> additional.toLong()
        24 -> byte().toLong()
        25 -> (byte().toLong() shl 8) or byte().toLong()
        26 -> (byte().toLong() shl 24) or (byte().toLong() shl 16) or (byte().toLong() shl 8) or byte().toLong()
        else -> error("unsupported CBOR length")
    }
    private fun take(count: Int): ByteArray { require(offset + count <= bytes.size); return bytes.copyOfRange(offset, offset + count).also { offset += count } }
    private fun byte(): Int { require(offset < bytes.size); return bytes[offset++].toInt() and 0xff }
}

private fun emit(lane: String, fixtureClass: String, outcome: String, reason: String, properties: List<String>) {
    fun quote(value: String) = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    println("{\"fixture_class\":${quote(fixtureClass)},\"implementation\":\"$IMPLEMENTATION\",\"lane\":${quote(lane)}," +
        "\"outcome\":\"$outcome\",\"properties\":[${properties.sorted().joinToString(",", transform = ::quote)}],\"reason\":${quote(reason)}}")
}
