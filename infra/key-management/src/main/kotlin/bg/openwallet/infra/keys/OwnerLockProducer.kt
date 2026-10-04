package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

private const val TRANSPORT_LOCK = "infra/platform/local/locks/synthetic-run-transport-v1.lock.json"
private const val SCHEMAS = "packages/contracts/generated/implementation-locks"

/**
 * The manager-side OPS-KEYS steps of `owner_lock_producer.py`, run inside one run's preparation gap.
 *
 * `issue` creates the run's transport root, certifies the single PKCS#11 edge SPKI and exits, so the sealed root
 * private key ends with this process. `provider` materializes the key-provider lock only from the accepted canonical
 * transport-lock bytes already at their owner path, so a provider lock cannot precede the transport lock. `admit`
 * exits 0 only when [ProviderLockAdmission] accepts both locks for the given root.
 */
fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "issue" -> {
            require(args.size == 6) { "issue <run-start> <teardown> <edge-spki.der> <authorities.txt> <out-dir>" }
            val custody = TransportRootCustody(Instant.parse(args[1]), Instant.parse(args[2]))
            val edge = custody.certifyExactEdge(Files.readAllBytes(Path.of(args[3])), Files.readAllLines(Path.of(args[4])))
            check(custody.sealed()) { "transport root issuance is not sealed" }
            val out = Path.of(args[5])
            Files.write(out.resolve("transport-root.der"), custody.root.certificateDer())
            Files.write(out.resolve("transport-edge.der"), edge)
        }
        "provider" -> {
            require(args.size == 5) { "provider <repository> <transport-root.der> <pins.txt> <out>" }
            val repository = Path.of(args[1])
            val pins = Files.readAllLines(Path.of(args[3])).map { line ->
                val (id, sha256) = line.split('=', limit = 2)
                RuntimePin(RuntimePinId.valueOf(id), sha256)
            }
            val lock = ProviderLockMaterializer(
                schemaObject(repository, "synthetic-key-provider-v1"),
                schemaObject(repository, "synthetic-run-transport-v1"),
                transportRootProjection(Files.readAllBytes(Path.of(args[2]))),
            ).materialize(
                Files.readAllBytes(repository.resolve("baseline/versions.lock")),
                Files.readAllBytes(repository.resolve(TRANSPORT_LOCK)),
                pins,
            )
            Files.write(Path.of(args[4]), lock)
        }
        "admit" -> {
            require(args.size == 3) { "admit <repository> <transport-root.der>" }
            val root = transportRootProjection(Files.readAllBytes(Path.of(args[2])))
            check(ProviderLockAdmission(Path.of(args[1]), root).admit().accepted) { "owner locks are not admitted" }
        }
        else -> throw IllegalArgumentException("issue | provider | admit")
    }
}

/** The public projection of an issued transport root, recomputed from its exact DER. */
internal fun transportRootProjection(der: ByteArray): TransportRootProjection {
    val certificate = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
    return TransportRootProjection(der, Digests.sha256(der), Digests.sha256(certificate.publicKey.encoded))
}

private fun schemaObject(repository: Path, name: String): JsonObject =
    StrictJson.parse(Files.readAllBytes(repository.resolve("$SCHEMAS/$name.schema.json"))).objectValue()
