package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.util.Arrays
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** OCI entry point: one exact non-seal domain and one mounted token directory. */
fun main() {
    fun required(name: String): String = System.getenv(name)?.takeIf(String::isNotBlank)
        ?: error("missing broker configuration: $name")
    // The build/deployment selection is explicit: a missing or unknown profile refuses the start,
    // before any token access, and there is no default (DEC-030, runtime_fallback: PROHIBITED).
    val profileId = System.getenv("BGOW_PROFILE_ID")
    KeySelection.fromProfileId(profileId)
    val runId = required("BGOW_RUN_ID")
    val domain = required("BGOW_BROKER_DOMAIN")
    require(runId.matches(Regex("[A-Za-z0-9_-]{1,64}")))
    require(domain.matches(Regex("[a-z][a-z0-9-]{0,63}")))
    val state = Path.of(required("BGOW_BROKER_STATE_DIR"))
    if (System.getenv("BGOW_BROKER_MODE") == "spire-bootstrap") {
        require(domain == "workload-identity") { "only the workload CA has a bootstrap endpoint" }
        val tls = bootstrapTls(
            Path.of(required("BGOW_BOOTSTRAP_TLS_KEYSTORE")),
            Path.of(required("BGOW_BOOTSTRAP_TLS_PASSWORD_FILE")),
        )
        BootstrapCaServer(
            tls, InetSocketAddress("0.0.0.0", 9443),
            SoftHsmToken(brokerTokenLabel(runId, domain), Path.of(required("BGOW_TOKEN_PIN_FILE"))),
            Path.of(required("BGOW_BOOTSTRAP_CREDENTIAL_FILE")), state, runId,
        ).use { it.serve() }
        return
    }
    require(System.getenv("BGOW_BROKER_MODE") == "normal") { "unknown broker mode" }
    require(Files.isRegularFile(state.resolve("bootstrap-retired"))) { "first live SPIRE SVID is required" }
    System.getenv("BGOW_BOOTSTRAP_CREDENTIAL_FILE")?.takeIf(String::isNotBlank)?.let {
        Files.deleteIfExists(Path.of(it))
    }
    val catalogue = KeyCatalogue.loadSelected(Path.of("/opt/bgow"), profileId)
    require(catalogue.declaresDomain(domain)) { "undeclared token domain for the selected profile" }
    val trustRoot = Files.newInputStream(Path.of(required("BGOW_TRUST_ROOT_DER"))).use { stream ->
        CertificateFactory.getInstance("X.509").generateCertificate(stream) as X509Certificate
    }
    val tls = serverTls(Path.of(required("BGOW_TLS_KEYSTORE")), Path.of(required("BGOW_TLS_PASSWORD_FILE")), trustRoot)
    val operatorApprovalKeys = loadOperatorApprovalKeys(Path.of(required("BGOW_OPERATOR_APPROVAL_KEYS_FILE")))
    val token = SoftHsmToken(brokerTokenLabel(runId, domain), Path.of(required("BGOW_TOKEN_PIN_FILE")))
    if (domain == "workload-identity") token.loadExistingP256(CA_KEY)
    val clock = MonotonicTrustedClock()
    Pkcs11KeyBroker(
        catalogue,
        domain,
        token,
        trustRoot,
        clock = clock::now,
        runId = runId,
        operatorApprovalKeys = operatorApprovalKeys,
    ).use { broker ->
        // SPIRE's initial CA exists before a normal SVID can select the run.
        // Other run keys are created only by the manager's prospective route.
        if (domain == "workload-identity") broker.provisionStaticCatalogue() else broker.resumeRun()
        BrokerRpcServer(tls, InetSocketAddress("0.0.0.0", 8443), broker).use { server ->
            val caServer = if (domain == "workload-identity") {
                NormalCaServer(tls, InetSocketAddress("0.0.0.0", 9443), token, broker, state, trustRoot)
            } else null
            val caFailure = AtomicReference<Throwable?>()
            val caThread = caServer?.let { endpoint ->
                Thread {
                    try { endpoint.serve() } catch (failure: Throwable) {
                        caFailure.set(failure)
                        server.close()
                    }
                }.apply { start() }
            }
            try { server.serve() } finally {
                caServer?.close()
                caThread?.join(5_000)
            }
            caFailure.get()?.let { throw IllegalStateException("normal SPIRE CA endpoint failed", it) }
        }
    }
}

/** Loads pinned operator approval public keys (JSON map of subject -> Base64/Base64URL X.509 SPKI DER). */
internal fun loadOperatorApprovalKeys(keysFile: Path): Map<String, PublicKey> {
    require(Files.isRegularFile(keysFile, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(keysFile)) {
        "operator approval keys file must be a regular non-symlink file"
    }
    val permissions = Files.getPosixFilePermissions(keysFile, LinkOption.NOFOLLOW_LINKS)
    val allowed0400 = setOf(PosixFilePermission.OWNER_READ)
    val allowed0600 = setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)
    require(permissions == allowed0400 || permissions == allowed0600) {
        "operator approval keys file must be 0400 or 0600"
    }
    val size = Files.size(keysFile)
    require(size in 1..65_536) { "operator approval keys file is empty or exceeds size limit" }
    val root = StrictJson.parse(Files.readAllBytes(keysFile)) as? JsonObject
        ?: throw IllegalArgumentException("operator approval keys file must contain a JSON object")
    require(root.members.isNotEmpty()) { "operator approval keys file must contain at least one pinned operator key" }
    val keys = LinkedHashMap<String, PublicKey>(root.members.size)
    for ((subject, rawValue) in root.members) {
        require(subject.isNotBlank() && subject.length <= 256 && subject.none(Char::isISOControl)) {
            "invalid operator approval subject"
        }
        val encoded = (rawValue as? JsonString)?.value?.trim()
            ?: throw IllegalArgumentException("operator approval key for $subject must be a Base64 SPKI string")
        require(encoded.isNotEmpty() && encoded.length <= 4096 && encoded.none(Char::isISOControl)) {
            "invalid operator approval key encoding for $subject"
        }
        val der = runCatching {
            if ('-' in encoded || '_' in encoded) Base64.getUrlDecoder().decode(encoded)
            else Base64.getDecoder().decode(encoded)
        }.getOrElse { throw IllegalArgumentException("malformed Base64 SPKI for $subject", it) }
        keys[subject] = parseOperatorPublicKey(der)
    }
    return keys
}

private fun parseOperatorPublicKey(spkiDer: ByteArray): PublicKey {
    val spec = X509EncodedKeySpec(spkiDer)
    for (algorithm in listOf("EC", "Ed25519")) {
        val parsed = runCatching { KeyFactory.getInstance(algorithm).generatePublic(spec) }.getOrNull()
        if (parsed != null) return parsed
    }
    throw IllegalArgumentException("unsupported operator approval public key algorithm")
}

/** SoftHSM2 permits at most 32 label bytes; hash long run/domain pairs deterministically. */
private fun brokerTokenLabel(runId: String, domain: String): String {
    val readable = "$runId-$domain"
    if (readable.length <= 32) return readable
    val digest = MessageDigest.getInstance("SHA-256")
        .digest(readable.toByteArray(StandardCharsets.US_ASCII))
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    return "bgow" + digest.take(28)
}

private fun bootstrapTls(keystorePath: Path, passwordFile: Path): SSLContext {
    require(Files.getFileStore(passwordFile).type() == "tmpfs") { "bootstrap TLS password must be on tmpfs" }
    require(Files.getPosixFilePermissions(passwordFile) ==
        setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) { "bootstrap TLS password must be 0600" }
    val passwordBytes = Files.readAllBytes(passwordFile)
    val password = String(passwordBytes, StandardCharsets.US_ASCII).toCharArray()
    Arrays.fill(passwordBytes, 0.toByte())
    try {
        val keys = KeyStore.getInstance("PKCS12")
        Files.newInputStream(keystorePath).use { keys.load(it, password) }
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, password) }
        return SSLContext.getInstance("TLSv1.3").apply { init(managers.keyManagers, null, null) }
    } finally {
        Arrays.fill(password, '\u0000')
    }
}

private fun serverTls(keystorePath: Path, passwordFile: Path, root: X509Certificate): SSLContext {
    require(Files.getFileStore(passwordFile).type() == "tmpfs") { "TLS keystore PIN must be on tmpfs" }
    require(Files.getPosixFilePermissions(passwordFile) ==
        setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) { "TLS keystore PIN must be 0600" }
    val passwordBytes = Files.readAllBytes(passwordFile)
    val password = String(passwordBytes, StandardCharsets.US_ASCII).toCharArray()
    Arrays.fill(passwordBytes, 0.toByte())
    try {
        val keys = KeyStore.getInstance("PKCS12")
        Files.newInputStream(keystorePath).use { keys.load(it, password) }
        val aliases = keys.aliases().toList().filter(keys::isKeyEntry)
        require(aliases.size == 1) { "broker TLS keystore must contain one workload identity" }
        val leaf = keys.getCertificate(aliases.single()) as? X509Certificate ?: error("broker TLS leaf is not X.509")
        val svid = WorkloadSvid(listOf(leaf.encoded))
        val identity = WorkloadIdentityVerifier(root, java.time.Instant::now).verifiedSpiffeId(svid)
        require(identity == "spiffe://bg-open-wallet.test/ops-keys") { "broker TLS identity mismatch" }
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, password) }
        val anchors = KeyStore.getInstance("PKCS12").apply {
            load(null, password)
            setCertificateEntry("run-root", root)
        }
        val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
        return SSLContext.getInstance("TLSv1.3").apply {
            init(managers.keyManagers, trustManagers.trustManagers, null)
        }
    } finally {
        Arrays.fill(password, '\u0000')
    }
}
