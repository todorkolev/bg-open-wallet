package bg.openwallet.infra.keys

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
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
 * exits 0 only when [ProviderLockAdmission] accepts both locks for the given root. `certificates` writes the seventeen
 * TBSCertificates of [RunCertificatePlan] for op 29 from the prospective horizon, the op 18 SPKIs (`<key-id>.spki`) and
 * the six RP registry-fixture lines of verifier-request-signer; it holds and writes no key.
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
        "certificates" -> {
            require(args.size == 10) {
                "certificates <profile> <overlay> <run-id> <generated-at> <run-start> <expires-at> <spki-dir> <rp-binding.txt> <out-dir>"
            }
            writeRunCertificateTbs(RunHorizon(args[1], args[2], args[3], Instant.parse(args[4]), Instant.parse(args[5]),
                Instant.parse(args[6])), Path.of(args[7]), Files.readAllLines(Path.of(args[8])), Path.of(args[9]))
        }
        else -> throw IllegalArgumentException("issue | provider | admit | certificates")
    }
}

/** `<subject>.tbs` for every plan row, each with a fresh distinct OS-CSPRNG serial of 120 to 128 bits. */
internal fun writeRunCertificateTbs(horizon: RunHorizon, spkiDirectory: Path, rpBinding: List<String>, out: Path) {
    val random = SecureRandom()
    val serials = HashSet<BigInteger>()
    for (row in RunCertificatePlan.rows) {
        var serial: BigInteger
        do serial = BigInteger(128, random) while (serial.bitLength() < 120 || !serials.add(serial))
        Files.write(out.resolve("${row.subject}.tbs"), RunCertificatePlan.tbs(row, horizon,
            Files.readAllBytes(spkiDirectory.resolve("${row.issuer}.spki")), Files.readAllBytes(spkiDirectory.resolve("${row.subject}.spki")),
            serial, if (row.subject == RunCertificatePlan.RP_LEAF) rpBinding else emptyList()))
    }
}

/** The public projection of an issued transport root, recomputed from its exact DER. */
internal fun transportRootProjection(der: ByteArray): TransportRootProjection {
    val certificate = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
    return TransportRootProjection(der, Digests.sha256(der), Digests.sha256(certificate.publicKey.encoded))
}

private fun schemaObject(repository: Path, name: String): JsonObject =
    StrictJson.parse(Files.readAllBytes(repository.resolve("$SCHEMAS/$name.schema.json"))).objectValue()
