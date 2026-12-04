package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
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
    // The SPIFFE trust domain is resolved before any token access: production refuses an absent
    // BGOW_SPIFFE_TRUST_DOMAIN instead of falling back to the test run domain.
    SpiffeTrustDomain.name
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
    val operatorApprovals = loadPinnedOperatorApprovals(
        Path.of(required("BGOW_OPERATOR_APPROVAL_KEYS_FILE")),
        requireRoles = true,
    )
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
        operatorApprovalKeys = operatorApprovals.keys,
        // Token lifecycle/temporal state; a writable volume under a read-only root filesystem.
        tokenStateRoot = Path.of(System.getenv("BGOW_TOKEN_STATE_DIR")?.takeIf(String::isNotBlank)
            ?: "/var/lib/softhsm/tokens"),
        operatorApprovalRoles = operatorApprovals.roles,
    ).use { broker ->
        // SPIRE's initial CA exists before a normal SVID can select the run.
        // Other run keys are created only by the manager's prospective route.
        if (domain == "workload-identity") broker.provisionStaticCatalogue() else broker.resumeRun()
        BrokerRpcServer(tls, InetSocketAddress("0.0.0.0", 8443), broker).use { server ->
            val caServer = if (domain == "workload-identity") {
                NormalCaServer(tls, InetSocketAddress("0.0.0.0", 9443), token, broker, state, trustRoot, clock::now)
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

/** Operator approval roles a pinned operator key may assert; every other role is refused at load. */
internal val PERMITTED_OPERATOR_APPROVAL_ROLES: Set<String> = setOf("MAKER", "CHECKER", "KEY_CUSTODIAN")

/** Pinned operator approval material: each subject's SPKI and the exact roles it may assert. */
internal data class PinnedOperatorApprovals(
    val keys: Map<String, PublicKey>,
    val roles: Map<String, Set<String>>,
)

/**
 * Legacy loader view. It accepts the role-pinned object form as well as the legacy
 * subject -> SPKI string form, and still rejects a public key shared by two subjects.
 */
internal fun loadOperatorApprovalKeys(keysFile: Path): Map<String, PublicKey> =
    loadPinnedOperatorApprovals(keysFile, requireRoles = false).keys

/**
 * Loads pinned operator approvals. Each member maps a subject to either a Base64/Base64URL
 * X.509 SPKI DER string (legacy, no role pin) or {"spki": "...", "roles": ["MAKER", ...]}.
 * With [requireRoles] every subject must pin at least one role from
 * [PERMITTED_OPERATOR_APPROVAL_ROLES]. One public key may belong to only one subject, so a
 * single private key can never satisfy both halves of a four-eyes approval.
 */
internal fun loadPinnedOperatorApprovals(keysFile: Path, requireRoles: Boolean): PinnedOperatorApprovals {
    // Mode 0400, 0440 (Kubernetes secret volume, fsGroup) or 0600; a regular file or the exact
    // Kubernetes atomic-writer projection inside its own mount directory; 1..64 KiB.
    val realFile = try {
        SoftHsmToken.requireMountedSecretFile(keysFile, false)
    } catch (failure: SecurityException) {
        throw IllegalArgumentException("operator approval keys file: ${failure.message}", failure)
    }
    require(Files.isRegularFile(realFile, LinkOption.NOFOLLOW_LINKS)) {
        "operator approval keys file must be a regular file"
    }
    val root = StrictJson.parse(Files.readAllBytes(realFile)) as? JsonObject
        ?: throw IllegalArgumentException("operator approval keys file must contain a JSON object")
    require(root.members.isNotEmpty()) { "operator approval keys file must contain at least one pinned operator key" }
    val keys = LinkedHashMap<String, PublicKey>(root.members.size)
    val roles = LinkedHashMap<String, Set<String>>(root.members.size)
    val owners = HashMap<String, String>(root.members.size)
    for ((subject, rawValue) in root.members) {
        require(subject.isNotBlank() && subject.length <= 256 && subject.none(Char::isISOControl)) {
            "invalid operator approval subject"
        }
        val (rawSpki, pinnedRoles) = when (rawValue) {
            is JsonString -> rawValue to null
            is JsonObject -> {
                require(rawValue.members.keys == setOf("spki", "roles")) {
                    "operator approval entry for $subject must contain exactly spki and roles"
                }
                val roleValues = (rawValue.members["roles"] as? JsonArray)?.values
                    ?: throw IllegalArgumentException("operator approval roles for $subject must be an array")
                val parsedRoles = roleValues.map { role ->
                    val text = (role as? JsonString)?.value
                        ?: throw IllegalArgumentException("operator approval role for $subject must be a string")
                    require(text in PERMITTED_OPERATOR_APPROVAL_ROLES) {
                        "operator approval role for $subject is not permitted"
                    }
                    text
                }
                require(parsedRoles.isNotEmpty() && parsedRoles.size == parsedRoles.toSet().size) {
                    "operator approval roles for $subject must be non-empty and unique"
                }
                rawValue.members["spki"] to parsedRoles.toSet()
            }
            else -> throw IllegalArgumentException("operator approval key for $subject must be a Base64 SPKI string or object")
        }
        require(!requireRoles || pinnedRoles != null) { "operator approval entry for $subject must pin its permitted roles" }
        val encoded = (rawSpki as? JsonString)?.value?.trim()
            ?: throw IllegalArgumentException("operator approval key for $subject must be a Base64 SPKI string")
        require(encoded.isNotEmpty() && encoded.length <= 4096 && encoded.none(Char::isISOControl)) {
            "invalid operator approval key encoding for $subject"
        }
        val der = runCatching {
            if ('-' in encoded || '_' in encoded) Base64.getUrlDecoder().decode(encoded)
            else Base64.getDecoder().decode(encoded)
        }.getOrElse { throw IllegalArgumentException("malformed Base64 SPKI for $subject", it) }
        val publicKey = parseOperatorPublicKey(der)
        val fingerprint = Base64.getEncoder().encodeToString(publicKey.encoded)
        val previousOwner = owners.putIfAbsent(fingerprint, subject)
        require(previousOwner == null) { "operator approval public key is pinned to more than one subject" }
        keys[subject] = publicKey
        if (pinnedRoles != null) roles[subject] = pinnedRoles
    }
    return PinnedOperatorApprovals(keys, roles)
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
    // tmpfs, mode 0400/0440/0600 (see SoftHsmToken.requireMountedSecretFile).
    val passwordBytes = Files.readAllBytes(SoftHsmToken.requireMountedSecretFile(passwordFile, true))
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
    // tmpfs, mode 0400/0440/0600 (see SoftHsmToken.requireMountedSecretFile).
    val passwordBytes = Files.readAllBytes(SoftHsmToken.requireMountedSecretFile(passwordFile, true))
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
        require(identity == SpiffeTrustDomain.id("ops-keys")) { "broker TLS identity mismatch" }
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
