package bg.openwallet.infra.keys

import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.SSLSocket

/** Runs in a client-only image with no SoftHSM library, token, PIN or broker implementation. */
fun main(args: Array<String>) {
    require(args.size in 2..3) { "broker address, client identity directory, and optional agreement mode required" }
    if (args.size == 3 && args[2] == "hostile-wrapper-shipped-image") {
        // Causal variant: the SHIPPED broker image (module and SoftHSM tools present) with only the client
        // closure on the classpath and no token or PIN mounted. Absence of the module is not what protects it.
        check(Files.exists(Path.of("/usr/lib/softhsm/libsofthsm2.so"))) { "shipped image lost its PKCS#11 module" }
        check(runCatching { Class.forName("bg.openwallet.infra.keys.SoftHsmToken") }.exceptionOrNull()
            is ClassNotFoundException) { "client class closure loaded the token caller" }
        check(runCatching { Files.newInputStream(Path.of("/run/secrets/token.pin")) }.exceptionOrNull()
            is java.nio.file.NoSuchFileException) { "client wrapper reached a PIN path" }
        check(runCatching { Files.list(Path.of("/var/lib/softhsm/tokens")).use { it.count() } }
            .let { it.isFailure || it.getOrNull() == 0L }) { "client wrapper enumerated token directories" }
        val slots = ProcessBuilder("/usr/bin/softhsm2-util", "--show-slots").redirectErrorStream(true).start()
        val listing = slots.inputStream.readAllBytes().toString(Charsets.UTF_8)
        slots.waitFor()
        check(!listing.contains("Initialized:         yes") && !Regex("Label:\\s+\\S").containsMatchIn(listing)) {
            "client wrapper enumerated a token"
        }
        println("LIVE_HOSTILE_WRAPPER_SHIPPED_IMAGE_MODULE_PRESENT_TOKEN_PIN_UNREACHABLE=PASS")
        return
    }
    check(!Files.exists(Path.of("/usr/lib/softhsm/libsofthsm2.so")))
    check(!Files.exists(Path.of("/var/lib/softhsm/tokens")))
    check(!Files.exists(Path.of("/run/secrets/token.pin")))
    if (args.size == 3 && args[2] == "hostile-wrapper") {
        check(runCatching { Class.forName("bg.openwallet.infra.keys.SoftHsmToken") }.exceptionOrNull()
            is ClassNotFoundException) { "client class closure loaded the token caller" }
        check(runCatching { System.load("/usr/lib/softhsm/libsofthsm2.so") }.exceptionOrNull()
            is UnsatisfiedLinkError) { "client wrapper loaded the PKCS#11 module" }
        check(runCatching { Files.newInputStream(Path.of("/run/secrets/token.pin")) }.isFailure) {
            "client wrapper read the broker PIN"
        }
        println("LIVE_HOSTILE_WRAPPER_PKCS11_TOKEN_PIN_REFUSED=PASS")
        return
    }

    val identity = Path.of(args[1])
    val password = Files.readString(identity.resolve("client.pass")).trim().toCharArray()
    val keys = KeyStore.getInstance("PKCS12")
    Files.newInputStream(identity.resolve("client.p12")).use { keys.load(it, password) }
    val alias = keys.aliases().asSequence().first { keys.isKeyEntry(it) }
    val leaf = keys.getCertificate(alias) as X509Certificate
    val root = Files.newInputStream(identity.resolve("bundle.0.pem")).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }
    val trust = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setCertificateEntry("spire-root", root)
    }
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(keys, password)
    }
    val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(trust)
    }
    val tls = SSLContext.getInstance("TLSv1.3").apply {
        init(keyManagers.keyManagers, trustManagers.trustManagers, null)
    }
    val client = RemoteKeyBrokerClient(tls, InetSocketAddress(args[0], 8443),
        "spiffe://bg-open-wallet.test/ops-keys")
    if (args.size == 3) {
        when (args[2]) {
            "agreement" -> liveAgreement(client, WorkloadSvid(listOf(leaf.encoded)))
            "envelope" -> liveEnvelope(client, WorkloadSvid(listOf(leaf.encoded)), tls, args[0], identity)
            else -> error("unknown client-only mode")
        }
        return
    }
    val payload = "BGOW-001.151 real client-only image mTLS request".toByteArray()
    val signed = client.sign(WorkloadSvid(listOf(leaf.encoded)), "supply-chain-tool-signer",
        "TRUSTED_SUPPLY_CHAIN_TOOL_IMAGE_SIGNING", "supply-chain-tooling", payload)
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signed.publicKeySpki)))
    verifier.update(payload)
    check(verifier.verify(signed.signature)) { "remote broker signature did not verify" }
    println("LIVE_CLIENT_ONLY_MTLS_SIGN=PASS")
}

private fun liveEnvelope(
    client: RemoteKeyBrokerClient,
    svid: WorkloadSvid,
    tls: SSLContext,
    brokerHost: String,
    identityDir: Path,
) {
    val keyId = "syn-data-wallet-provider"
    val purpose = "WALLET_PROVIDER_DATA_ENVELOPE_ENCRYPTION"
    val domain = "wallet-data"
    val aad = "SVC-WP/run-bound-envelope".toByteArray(Charsets.US_ASCII)
    val plaintext = "synthetic remote wallet envelope".toByteArray(Charsets.US_ASCII)
    val digest = MessageDigest.getInstance("SHA-256").digest(plaintext)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    val runId = Files.readString(identityDir.resolve("run.id")).trim()
    fun loadOperatorKey(subject: String): PrivateKey {
        val der = Files.readAllBytes(identityDir.resolve("operator-$subject.pkcs8.der"))
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
    }
    val operatorKeys = mapOf(
        "maker" to loadOperatorKey("maker"),
        "checker" to loadOperatorKey("checker"),
        "custodian" to loadOperatorKey("custodian"),
    )
    fun signApproval(subject: String, role: String, action: String, keyVersionId: String): Approval {
        val jti = UUID.randomUUID().toString()
        val exp = Instant.now().epochSecond + 300L
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(operatorKeys.getValue(subject))
            update(approvalSigningPayload(action, domain, keyId, role, subject, runId, keyVersionId, jti, exp))
        }.sign()
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, exp)
    }
    fun refused(reason: KeyBrokerRefusalReason, call: () -> Unit) {
        val failure = runCatching(call).exceptionOrNull() as? KeyBrokerRefusalException
        check(failure?.reason == reason) { "wrong envelope refusal: ${failure?.reason}" }
    }
    val wrapped = client.wrap(svid, keyId, purpose, domain, aad, plaintext.inputStream(), digest, 1024)
    check(wrapped.wrappedDek.isEmpty() && wrapped.wrappingNonce.isEmpty()) { "remote envelope exported a DEK" }
    check(client.unwrap(svid, wrapped, purpose, domain, aad, 1024).contentEquals(plaintext))
    (tls.socketFactory.createSocket() as SSLSocket).use { socket ->
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.soTimeout = 5_000
        socket.connect(InetSocketAddress(brokerHost, 8443), 5_000)
        socket.startHandshake()
        DataOutputStream(socket.outputStream).apply {
            writeInt(0x42474b31)
            writeByte(127) // No export operation exists in the typed broker protocol.
            flush()
        }
        val first = try { socket.inputStream.read() } catch (_: IOException) { -1 }
        check(first == -1) { "broker returned bytes for an attempted key export operation" }
    }
    println("LIVE_CLIENT_ONLY_EXPORT_OPCODE_REFUSED=PASS")
    refused(KeyBrokerRefusalReason.WRONG_PURPOSE) {
        client.unwrap(svid, wrapped, "OTHER_PURPOSE", domain, aad, 1024)
    }
    refused(KeyBrokerRefusalReason.WRONG_DOMAIN) {
        client.unwrap(svid, wrapped, purpose, "platform-data", aad, 1024)
    }
    refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) {
        client.unwrap(svid, wrapped, purpose, domain, "changed-aad".toByteArray(), 1024)
    }
    refused(KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH) {
        client.wrap(svid, keyId, purpose, domain, aad, plaintext.inputStream(), "0".repeat(64), 1024)
    }
    refused(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) {
        client.rotateEnvelope(svid, keyId, purpose, domain,
            setOf(Approval("MAKER", "same"), Approval("CHECKER", "same")))
    }
    refused(KeyBrokerRefusalReason.ROTATION_NOT_DUE) {
        client.rotateEnvelope(svid, keyId, purpose, domain,
            setOf(
                signApproval("maker", "MAKER", "ROTATE_ENVELOPE", wrapped.keyVersionId),
                signApproval("checker", "CHECKER", "ROTATE_ENVELOPE", wrapped.keyVersionId),
            ))
    }
    check(client.status(keyId) == KeyStatus.CURRENT)
    check(client.revoke(svid, keyId, domain,
        setOf(
            signApproval("maker", "MAKER", "REVOKE", wrapped.keyVersionId),
            signApproval("checker", "CHECKER", "REVOKE", wrapped.keyVersionId),
        )))
    refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        client.unwrap(svid, wrapped, purpose, domain, aad, 1024)
    }
    check(client.destroy(svid, keyId, domain,
        setOf(
            signApproval("custodian", "KEY_CUSTODIAN", "DESTROY", wrapped.keyVersionId),
            signApproval("checker", "CHECKER", "DESTROY", wrapped.keyVersionId),
        )))
    check(client.status(keyId) == KeyStatus.DESTROYED)
    println("LIVE_CLIENT_ONLY_MTLS_AEAD30_ENVELOPE=PASS")
}

private fun liveAgreement(client: RemoteKeyBrokerClient, svid: WorkloadSvid) {
    val keyId = "syn-verifier-response-ecdh-connected_1"
    val purpose = "OPENID4VP_RESPONSE_DECRYPTION"
    val domain = "verifier-response"
    val partyV = "bgow-connected-verifier".toByteArray(Charsets.US_ASCII)
    val advertised = setOf("A128GCM")
    val public = client.agreementPublic(svid, keyId, purpose, domain, partyV, advertised)
    check(public.keyVersionId.startsWith("$keyId."))
    val ephemeral = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    val curve = ephemeral.public as ECPublicKey
    val peer = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
        ECPoint(BigInteger(1, public.x), BigInteger(1, public.y)), curve.params))
    val agreement = KeyAgreement.getInstance("ECDH")
    agreement.init(ephemeral.private)
    agreement.doPhase(peer, true)
    val z = agreement.generateSecret()
    check(z.size == 32)
    val apu = ByteArray(16).also(SecureRandom()::nextBytes)
    val coordinate: (BigInteger) -> ByteArray = { value ->
        value.toByteArray().let { encoded -> ByteArray(32 - encoded.size.coerceAtMost(32)) + encoded.takeLast(32) }
    }
    val b64: (ByteArray) -> String = { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
    val header = """{"alg":"ECDH-ES","enc":"A128GCM","epk":{"kty":"EC","crv":"P-256","x":"${b64(coordinate(curve.w.affineX))}","y":"${b64(coordinate(curve.w.affineY))}"},"apu":"${b64(apu)}","apv":"${b64(partyV)}","kid":"$keyId"}"""
    val protected = b64(header.toByteArray(Charsets.US_ASCII))
    val length: (ByteArray) -> ByteArray = { value -> ByteBuffer.allocate(4).putInt(value.size).array() + value }
    val otherInfo = length("A128GCM".toByteArray(Charsets.US_ASCII)) + length(apu) + length(partyV) +
        ByteBuffer.allocate(4).putInt(128).array()
    val cek = MessageDigest.getInstance("SHA-256").digest(byteArrayOf(0, 0, 0, 1) + z + otherInfo).copyOf(16)
    z.fill(0)
    val iv = ByteArray(12).also(SecureRandom()::nextBytes)
    val plaintext = "BGOW-001.151 opaque JOSE token agreement".toByteArray(Charsets.US_ASCII)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
    cipher.updateAAD(protected.toByteArray(Charsets.US_ASCII))
    val encrypted = cipher.doFinal(plaintext)
    cek.fill(0)
    val compact = "$protected..${b64(iv)}.${b64(encrypted.copyOfRange(0, encrypted.size - 16))}.${b64(encrypted.copyOfRange(encrypted.size - 16, encrypted.size))}"
        .toByteArray(Charsets.US_ASCII)
    fun refused(reason: KeyBrokerRefusalReason, request: () -> Unit) {
        val failure = runCatching(request).exceptionOrNull() as? KeyBrokerRefusalException
        check(failure?.reason == reason) { "wrong agreement refusal: ${failure?.reason}" }
    }
    refused(KeyBrokerRefusalReason.WRONG_DOMAIN) {
        client.decryptAgreement(svid, keyId, purpose, "evidence", compact)
    }
    val wrongAlg = header.replace("\"ECDH-ES\"", "\"ECDH-ES+A128KW\"")
    refused(KeyBrokerRefusalReason.INVALID_AGREEMENT) {
        client.decryptAgreement(svid, keyId, purpose, domain,
            (b64(wrongAlg.toByteArray(Charsets.US_ASCII)) + "." + compact.toString(Charsets.US_ASCII).substringAfter('.')).toByteArray(Charsets.US_ASCII))
    }
    check(client.decryptAgreement(svid, keyId, purpose, domain, compact).contentEquals(plaintext))
    val digest = MessageDigest.getInstance("SHA-256").digest(compact)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    refused(KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND) {
        client.finishAgreement(svid, keyId, purpose, domain, "0".repeat(64))
    }
    check(client.finishAgreement(svid, keyId, purpose, domain, digest))
    refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        client.decryptAgreement(svid, keyId, purpose, domain, compact)
    }
    println("LIVE_CLIENT_ONLY_MTLS_JOSE_AGREEMENT=PASS")
}
