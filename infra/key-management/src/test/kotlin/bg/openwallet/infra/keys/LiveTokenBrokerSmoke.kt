package bg.openwallet.infra.keys

import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

/** Runs only in the task-owned SoftHSM2 container; never in the portable Gradle test target. */
fun main(args: Array<String>) {
    require(args.size == 2 || (args.size == 3 && args[0] in setOf("supply-chain-tooling", "workload-identity")) ||
        (args.size == 4 && args[0] in setOf("wallet-provider", "wallet-data")))
    requireImageProductionClasses()
    val domain = args[0]
    val moduleRoot = Path.of(args[1])
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val issuer = TypedKeyBroker("token-smoke", catalogue, SecureRandom(), Instant::now).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val token = SoftHsmToken("bgow-probe-$domain", Path.of("/tmp/token.pin"))
    if (domain == "workload-identity" && args[2] in setOf("bootstrap", "bootstrap-restart", "revoke")) {
        val first = bootstrapCaPublicSpki(token)
        check(bootstrapCaPublicSpki(token).contentEquals(first))
    }
    val lifecycleNow = AtomicReference(Instant.now())
    val nonceCollisionRandom = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) {
            if (bytes.size == 12) bytes.fill(7.toByte()) else super.nextBytes(bytes)
        }
    }
    val approver = TestOperatorApprover()
    Pkcs11KeyBroker(catalogue, domain, token, root,
        if (domain == "wallet-data") nonceCollisionRandom else SecureRandom(),
        Instant::now, lifecycleNow::get, operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles).use { broker ->
            broker.provisionStaticCatalogue()
            when (domain) {
                "workload-identity" -> {
                    require(args.size == 3)
                    val payload = "SPIRE CA status-gated digest signing".toByteArray()
                    val digest = MessageDigest.getInstance("SHA-256").digest(payload)
                    if (args[2] in setOf("bootstrap", "bootstrap-restart", "revoke")) {
                        val signature = broker.signCaDigestForVerifiedSpire(digest)
                        val publicSpki = token.loadExistingP256(CA_KEY)
                        val caVersionId = CA_KEY + "." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(publicSpki))
                        val verifier = Signature.getInstance("SHA256withECDSA")
                        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicSpki)))
                        verifier.update(payload)
                        check(verifier.verify(signature))
                        if (args[2] == "revoke") {
                            val svid = issuer.issue("spiffe://bg-open-wallet.test/ops-iam")
                            check(broker.revoke(svid, CA_KEY, domain,
                                approver.makerChecker("REVOKE", domain, CA_KEY, "", caVersionId)))
                            val premature = runCatching { broker.destroy(svid, CA_KEY, domain,
                                approver.custodianChecker("DESTROY", domain, CA_KEY, "", caVersionId)) }
                                .exceptionOrNull() as? KeyBrokerRefusalException
                            check(premature?.reason == KeyBrokerRefusalReason.UNPROVEN_VERIFICATION_HORIZON)
                            check(broker.status(CA_KEY) == KeyStatus.REVOKED)
                            check(token.loadExistingP256(CA_KEY).contentEquals(publicSpki))
                            println("CA_PREMATURE_PRIVATE_DESTROY_REFUSAL=${premature.reason}")
                        }
                    } else check(args[2] == "revoked-restart" && broker.status(CA_KEY) == KeyStatus.REVOKED)
                    if (args[2] in setOf("revoke", "revoked-restart")) {
                        val refusal = runCatching { broker.signCaDigestForVerifiedSpire(digest) }
                            .exceptionOrNull() as? KeyBrokerRefusalException
                        check(refusal?.reason == KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                    }
                    println("LIVE_TOKEN_BROKER_CA_STATUS_${args[2].uppercase().replace('-', '_')}=PASS")
                }
                "wallet-provider" -> {
                    require(args.size == 4) { "wallet-provider admission fixtures are required" }
                    val unknownClass = runCatching { KeyCatalogue.load(Path.of(args[2])) }.exceptionOrNull()
                    check(unknownClass is IllegalArgumentException &&
                        unknownClass.message?.contains("unknown key class") == true)
                    val unknownOwner = runCatching { KeyCatalogue.load(Path.of(args[3])) }.exceptionOrNull()
                    check(unknownOwner is IllegalArgumentException &&
                        unknownOwner.message?.contains("unknown service owner") == true)
                    val payload = "distinct synthetic runtime token material".toByteArray()
                    val digests = listOf("wp-wia-signer", "wp-ka-signer").map { keyId ->
                        val definition = requireNotNull(catalogue.static(keyId))
                        val svid = issuer.issue(authorisedSpiffeId(definition))
                        val signed = broker.sign(svid, keyId, definition.purpose, domain, payload)
                        val verifier = Signature.getInstance("SHA256withECDSA")
                        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signed.publicKeySpki)))
                        verifier.update(payload)
                        check(verifier.verify(signed.signature))
                        MessageDigest.getInstance("SHA-256").digest(signed.publicKeySpki)
                            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    }
                    check(digests[0] != digests[1]) { "two purposes reused public key material" }
                    val definition = requireNotNull(catalogue.static("wp-wia-signer"))
                    val svid = issuer.issue(authorisedSpiffeId(definition))
                    val unknownKey = runCatching {
                        broker.sign(svid, "unregistered-key", definition.purpose, domain, payload)
                    }.exceptionOrNull() as? KeyBrokerRefusalException
                    check(unknownKey?.reason == KeyBrokerRefusalReason.UNKNOWN_KEY)
                    val unknownDomain = runCatching {
                        broker.sign(svid, definition.keyId, definition.purpose, "unregistered-domain", payload)
                    }.exceptionOrNull() as? KeyBrokerRefusalException
                    check(unknownDomain?.reason == KeyBrokerRefusalReason.WRONG_DOMAIN)
                    println("SPKI_WIA_SHA256=${digests[0]}")
                    println("SPKI_KA_SHA256=${digests[1]}")
                    println("LIVE_TOKEN_BROKER_UNKNOWN_CLASS_OWNER_DOMAIN_REFUSED=PASS")
                    println("LIVE_TOKEN_BROKER_WALLET_PROVIDER_UNIQUENESS=PASS")
                }
                "supply-chain-tooling", "witness-audit" -> {
                    val keyId = if (domain == "supply-chain-tooling") "supply-chain-tool-signer" else "witness-audit-c2sp"
                    val definition = requireNotNull(catalogue.static(keyId))
                    val svid = issuer.issue(authorisedSpiffeId(definition))
                    val payload = "live token-backed broker".toByteArray()
                    if (domain == "supply-chain-tooling" && args.size == 3) {
                        fun denied() {
                            val failure = runCatching {
                                broker.sign(svid, keyId, definition.purpose, domain, payload)
                            }.exceptionOrNull() as? KeyBrokerRefusalException
                            check(failure?.reason == KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                        }
                        when (args[2]) {
                            "revoke" -> {
                                val signed = broker.sign(svid, keyId, definition.purpose, domain, payload)
                                check(signed.publicKeySpki.isNotEmpty())
                                check(broker.revoke(svid, keyId, domain,
                                    approver.makerChecker("REVOKE", domain, keyId, "", signed.keyVersionId)))
                                denied()
                                check(broker.status(keyId) == KeyStatus.REVOKED)
                            }
                            "revoked-restart" -> {
                                check(broker.status(keyId) == KeyStatus.REVOKED)
                                denied()
                            }
                            "destroy" -> {
                                check(broker.status(keyId) == KeyStatus.REVOKED)
                                val publicSpki = token.loadExistingP256(keyId)
                                val versionId = keyId + "." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                                    MessageDigest.getInstance("SHA-256").digest(publicSpki))
                                check(broker.destroy(svid, keyId, domain,
                                    approver.custodianChecker("DESTROY", domain, keyId, "", versionId)))
                                check(broker.status(keyId) == KeyStatus.DESTROYED)
                                denied()
                            }
                            "destroyed-restart" -> {
                                check(broker.status(keyId) == KeyStatus.DESTROYED)
                                denied()
                            }
                            else -> error("unknown static history phase")
                        }
                        println("LIVE_TOKEN_BROKER_STATIC_HISTORY_${args[2].uppercase().replace('-', '_')}=PASS")
                        return@use
                    }
                    val signature = broker.sign(svid, keyId, definition.purpose, domain, payload)
                    val algorithm = if (domain == "supply-chain-tooling") "SHA256withECDSA" else "Ed25519"
                    val keyType = if (domain == "supply-chain-tooling") "EC" else "Ed25519"
                    val verifier = Signature.getInstance(algorithm)
                    verifier.initVerify(KeyFactory.getInstance(keyType).generatePublic(X509EncodedKeySpec(signature.publicKeySpki)))
                    verifier.update(payload)
                    check(verifier.verify(signature.signature)) { "token broker $algorithm verification" }
                    val wrong = issuer.issue("spiffe://bg-open-wallet.test/unrelated")
                    val refusal = runCatching { broker.sign(wrong, keyId, definition.purpose, domain, payload) }
                        .exceptionOrNull() as? KeyBrokerRefusalException
                    check(refusal?.reason == KeyBrokerRefusalReason.WRONG_IDENTITY) { "wrong workload accepted" }
                    println("LIVE_TOKEN_BROKER_${domain.uppercase().replace('-', '_')}=PASS")
                }
                "evidence" -> {
                    val keyId = "syn-evidence-object-object_A"
                    val pattern = requireNotNull(catalogue.pattern(keyId))
                    val owner = StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain)
                    val svid = issuer.issue(authorisedSpiffeId(owner))
                    val payload = "protected evidence".toByteArray()
                    val digest = MessageDigest.getInstance("SHA-256").digest(payload)
                        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    val wrapped = broker.wrap(svid, keyId, pattern.purpose, domain, "aad".toByteArray(), payload.inputStream(), digest, 1024)
                    check(wrapped.wrappedDek.isEmpty() && wrapped.wrappingNonce.isEmpty()) { "a non-extractable DEK escaped" }
                    check(broker.unwrap(svid, wrapped, pattern.purpose, domain, "aad".toByteArray(), 1024).contentEquals(payload))
                    check(broker.destroyForCryptoErasure(svid, keyId, pattern.purpose, domain))
                    check(broker.status(keyId) == KeyStatus.DESTROYED)
                    println("LIVE_TOKEN_BROKER_EVIDENCE=PASS")
                }
                "wallet-data" -> {
                    require(args.size == 4) { "AEAD overlap admission fixtures are required" }
                    val ambiguous = runCatching { KeyCatalogue.load(Path.of(args[2])) }.exceptionOrNull()
                    check(ambiguous is IllegalArgumentException &&
                        ambiguous.message?.contains("ambiguous decrypt overlap") == true)
                    val excess = runCatching { KeyCatalogue.load(Path.of(args[3])) }.exceptionOrNull()
                    check(excess is IllegalArgumentException &&
                        excess.message?.contains("excess decrypt overlap") == true)
                    val keyId = "syn-data-wallet-provider"
                    val pattern = requireNotNull(catalogue.pattern(keyId))
                    val owner = StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain)
                    val svid = issuer.issue(authorisedSpiffeId(owner))
                    val plaintext = "wallet provider envelope".toByteArray()
                    val aad = "wallet-provider/run-bound".toByteArray()
                    val digest = MessageDigest.getInstance("SHA-256").digest(plaintext)
                        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    fun wrap() = broker.wrap(svid, keyId, pattern.purpose, domain, aad,
                        plaintext.inputStream(), digest, 1024)
                    fun unwrap(value: OpaqueWrappedObject) = broker.unwrap(svid, value, pattern.purpose, domain, aad, 1024)
                    fun refuses(reason: KeyBrokerRefusalReason, operation: () -> Unit) {
                        val observed = runCatching(operation).exceptionOrNull() as? KeyBrokerRefusalException
                        check(observed?.reason == reason) { "expected $reason; received ${observed?.reason}" }
                    }
                    val original = wrap()
                    check(original.wrappedDek.isEmpty() && original.wrappingNonce.isEmpty())
                    check(unwrap(original).contentEquals(plaintext))
                    refuses(KeyBrokerRefusalReason.NONCE_REUSE) { wrap() }
                    val sameActor = setOf(Approval("MAKER", "same"), Approval("CHECKER", "same"))
                    refuses(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) {
                        broker.rotateEnvelope(svid, keyId, pattern.purpose, domain, sameActor)
                    }
                    refuses(KeyBrokerRefusalReason.ROTATION_NOT_DUE) {
                        broker.rotateEnvelope(svid, keyId, pattern.purpose, domain,
                            approver.makerChecker("ROTATE_ENVELOPE", domain, keyId, "", original.keyVersionId))
                    }
                    val start = lifecycleNow.get()
                    lifecycleNow.set(start.plus(Duration.ofDays(23)))
                    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { wrap() }
                    val nextVersion = broker.rotateEnvelope(svid, keyId, pattern.purpose, domain,
                        approver.makerChecker("ROTATE_ENVELOPE", domain, keyId, "", original.keyVersionId))
                    check(nextVersion != original.keyVersionId)
                    check(unwrap(original).contentEquals(plaintext))
                    val successor = wrap()
                    check(successor.keyVersionId == nextVersion && unwrap(successor).contentEquals(plaintext))
                    lifecycleNow.set(start.plus(Duration.ofDays(24)))
                    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(original) }
                    check(unwrap(successor).contentEquals(plaintext))
                    check(broker.revoke(svid, keyId, domain,
                        approver.makerChecker("REVOKE", domain, keyId, "", successor.keyVersionId)))
                    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { unwrap(successor) }
                    check(broker.destroy(svid, keyId, domain,
                        approver.custodianChecker("DESTROY", domain, keyId, "", successor.keyVersionId)))
                    check(broker.status(keyId) == KeyStatus.DESTROYED)
                    println("LIVE_TOKEN_BROKER_INVALID_OVERLAP_POLICY_REFUSED=PASS")
                    println("LIVE_TOKEN_BROKER_AEAD30_ROTATION_NONCE_OVERLAP=PASS")
                }
                else -> error("unsupported smoke domain")
            }
    }
}
