package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

/** Two separate JVM invocations share only a real token volume and a private ciphertext fixture. */
fun main(args: Array<String>) {
    require(args.size == 3 && args[0] == "wallet-data" && args[2] in setOf("seed", "resume"))
    requireImageProductionClasses()
    val catalogue = KeyCatalogue.load(Path.of(args[1]).resolve("catalogue.json"))
    val issuer = TypedKeyBroker("restart-probe", catalogue, SecureRandom(), Instant::now).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val keyId = "syn-data-wallet-provider"
    val pattern = requireNotNull(catalogue.pattern(keyId))
    val owner = StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, "wallet-data")
    val svid = issuer.issue(authorisedSpiffeId(owner))
    val plaintext = "synthetic wallet restart envelope".toByteArray()
    val aad = "wallet-provider/restart-bound".toByteArray()
    val digest = MessageDigest.getInstance("SHA-256").digest(plaintext)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    val fixture = Path.of("/run/probe/objects")
    val initial = if (args[2] == "seed") Instant.now() else DataInputStream(Files.newInputStream(fixture)).use {
        Instant.parse(it.readUTF())
    }
    val now = AtomicReference(initial)
    val repeatedNonce = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) {
            if (bytes.size == 12) bytes.fill(7.toByte()) else super.nextBytes(bytes)
        }
    }
    val approver = TestOperatorApprover()
    val token = SoftHsmToken("bgow-probe-wallet-data", Path.of("/tmp/token.pin"))
    Pkcs11KeyBroker(
        catalogue,
        "wallet-data",
        token,
        root,
        repeatedNonce,
        Instant::now,
        now::get,
        operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles,
    ).use { broker ->
            broker.provisionStaticCatalogue()
            fun wrap() = broker.wrap(svid, keyId, pattern.purpose, "wallet-data", aad,
                plaintext.inputStream(), digest, 1024)
            fun unwrap(value: OpaqueWrappedObject) = broker.unwrap(svid, value, pattern.purpose,
                "wallet-data", aad, 1024)
            fun refuses(reason: KeyBrokerRefusalReason, operation: () -> Unit) {
                val observed = runCatching(operation).exceptionOrNull() as? KeyBrokerRefusalException
                check(observed?.reason == reason) { "expected $reason; observed ${observed?.reason}" }
            }
            if (args[2] == "seed") {
                val original = wrap()
                check(unwrap(original).contentEquals(plaintext))
                refuses(KeyBrokerRefusalReason.NONCE_REUSE) { wrap() }
                refuses(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) {
                    broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data",
                        setOf(Approval("MAKER", "same"), Approval("CHECKER", "same")))
                }
                refuses(KeyBrokerRefusalReason.ROTATION_NOT_DUE) {
                    broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data",
                        approver.makerChecker("ROTATE_ENVELOPE", "wallet-data", keyId, "", original.keyVersionId))
                }
                now.set(initial.plus(Duration.ofDays(23)))
                refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { wrap() }
                val successorId = broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data",
                    approver.makerChecker("ROTATE_ENVELOPE", "wallet-data", keyId, "", original.keyVersionId))
                val successor = wrap()
                check(successor.keyVersionId == successorId)
                check(unwrap(original).contentEquals(plaintext))
                Files.newOutputStream(fixture, java.nio.file.StandardOpenOption.CREATE_NEW).use { stream ->
                    DataOutputStream(stream).use { output ->
                        output.writeUTF(initial.toString())
                        for (wrapped in listOf(original, successor)) {
                            output.writeUTF(wrapped.logicalKeyId)
                            output.writeUTF(wrapped.keyVersionId)
                            output.writeInt(wrapped.objectNonce.size)
                            output.write(wrapped.objectNonce)
                            output.writeInt(wrapped.ciphertext.size)
                            output.write(wrapped.ciphertext)
                        }
                    }
                }
                Files.setPosixFilePermissions(fixture, PosixFilePermissions.fromString("rw-------"))
                println("LIVE_ENVELOPE_RESTART_SEED=PASS")
            } else {
                fun readWrapped(input: DataInputStream): OpaqueWrappedObject {
                    val logical = input.readUTF()
                    val version = input.readUTF()
                    val nonceSize = input.readInt()
                    check(nonceSize == 12)
                    val nonce = ByteArray(nonceSize).also(input::readFully)
                    val ciphertextSize = input.readInt()
                    check(ciphertextSize in 16..1040)
                    val ciphertext = ByteArray(ciphertextSize).also(input::readFully)
                    return OpaqueWrappedObject(logical, version, nonce, ciphertext, byteArrayOf(), byteArrayOf())
                }
                val objects = DataInputStream(Files.newInputStream(fixture)).use { input ->
                    check(Instant.parse(input.readUTF()) == initial)
                    val pair = listOf(readWrapped(input), readWrapped(input))
                    check(input.read() == -1)
                    pair
                }
                val original = objects[0]
                val successor = objects[1]
                now.set(initial.plus(Duration.ofDays(23)))
                check(unwrap(original).contentEquals(plaintext))
                check(unwrap(successor).contentEquals(plaintext))
                refuses(KeyBrokerRefusalReason.NONCE_REUSE) { wrap() }
                now.set(initial.plus(Duration.ofDays(24)))
                refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(original) }
                check(unwrap(successor).contentEquals(plaintext))
                check(broker.revoke(svid, keyId, "wallet-data",
                    approver.makerChecker("REVOKE", "wallet-data", keyId, "", successor.keyVersionId)))
                refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { unwrap(successor) }
                check(broker.destroy(svid, keyId, "wallet-data",
                    approver.custodianChecker("DESTROY", "wallet-data", keyId, "", successor.keyVersionId)))
                check(broker.status(keyId) == KeyStatus.DESTROYED)
                println("LIVE_ENVELOPE_RESTART_RECOVER_OVERLAP_NONCE_ERASURE=PASS")
            }
    }
}
