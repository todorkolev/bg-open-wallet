package bg.openwallet.verifier.proximity

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import bg.openwallet.androidwallet.DerEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date

/** Key store able to create and remove the verifier's non-exportable reader key. */
interface ReaderProvisioningKeyStore : ReaderAuthKeyStore {
    fun generate(alias: String): ReaderAuthKey
    fun delete(alias: String)
}

/** Durable storage for public provisioning material (issued reader chain, signed trust list). */
interface ProvisioningTextStore {
    fun load(): String?
    fun save(value: String)
    fun clear()
}

/** The issued reader certificate chain was refused; nothing was stored. */
class ReaderProvisioningRejected(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Offline reader-certificate provisioning for the verifier (which has no network permission):
 *
 * 1. [certificationRequest] creates (or reuses) a hardware-backed P-256 key at [alias] and returns a
 *    DER PKCS#10 `CertificationRequest` signed with that key, requesting `digitalSignature` and the
 *    ISO/IEC 18013-5 reader-authentication EKU. The operator submits it to the RP registration CA.
 * 2. [importIssuedChain] admits the returned chain (leaf first, ending at the issuing root) only if
 *    the leaf certifies exactly this key, is currently valid, is an end-entity
 *    `digitalSignature` certificate with an admitted reader EKU, and every link verifies.
 * 3. [signer] returns a [ReaderRequestSigner] over the stored chain, re-validated on every call.
 */
class VerifierReaderProvisioning(
    private val keys: ReaderProvisioningKeyStore,
    private val store: ProvisioningTextStore,
    private val approvedAccessRoots: () -> List<X509Certificate>,
    private val alias: String = DEFAULT_ALIAS,
    private val admittedReaderEkus: Set<String> = setOf(X509Certificates.READER_AUTH_EKU_OID),
    private val clock: () -> Instant?,
    private val readerAccessPolicy: () -> ProximityReaderAccessPolicy? = { null },
    private val plannedTeardown: () -> Instant? = { null },
    private val expectedIntendedUse: String = DEFAULT_INTENDED_USE,
    private val requiredAttributes: Set<String> = setOf(DisclosureMinimizer.AGE_ATTRIBUTE),
) {
    @Synchronized
    fun certificationRequest(commonName: String, organization: String? = null): ByteArray {
        require(commonName.isNotBlank() && commonName.length <= 64) { "reader common name must be 1..64 characters" }
        require(organization == null || organization.isNotBlank() && organization.length <= 64) { "organization must be 1..64 characters" }
        val key = keys.open(alias) ?: keys.generate(alias)
        X509Certificates.requireP256(key.publicKey)
        val rdns = buildList {
            organization?.let { add(rdn(ORGANIZATION_OID, it)) }
            add(rdn(COMMON_NAME_OID, commonName))
        }
        val extensions = DerEncoding.sequence(
            DerEncoding.sequence(
                DerEncoding.oid(KEY_USAGE_OID),
                DerEncoding.boolean(true),
                DerEncoding.octetString(DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7)),
            ),
            DerEncoding.sequence(
                DerEncoding.oid(EXTENDED_KEY_USAGE_OID),
                DerEncoding.octetString(DerEncoding.sequence(*admittedReaderEkus.sorted().map(DerEncoding::oid).toTypedArray())),
            ),
        )
        val extensionRequest = DerEncoding.sequence(DerEncoding.oid(EXTENSION_REQUEST_OID), DerEncoding.set(extensions))
        val info = DerEncoding.sequence(
            DerEncoding.integer(BigInteger.ZERO),
            DerEncoding.sequence(*rdns.toTypedArray()),
            key.publicKey.encoded,
            DerEncoding.context(0, extensionRequest),
        )
        val signature = key.signEs256Der(info)
        return DerEncoding.sequence(
            info,
            DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID)),
            DerEncoding.bitString(signature),
        )
    }

    fun certificationRequestPem(commonName: String, organization: String? = null): String =
        pem("CERTIFICATE REQUEST", certificationRequest(commonName, organization))

    /** Parses one or more PEM `CERTIFICATE` blocks (leaf first) and imports them. */
    fun importIssuedChainPem(pem: String): List<X509Certificate> {
        val blocks = PEM_BLOCK.findAll(pem).map { match ->
            Base64.getMimeDecoder().decode(match.groupValues[1])
        }.toList()
        if (blocks.isEmpty()) throw ReaderProvisioningRejected("no PEM certificate found")
        return importIssuedChain(blocks)
    }

    @Synchronized
    fun importIssuedChain(chainDer: List<ByteArray>): List<X509Certificate> {
        val chain = try {
            chainDer.map(X509Certificates::parse)
        } catch (error: java.security.cert.CertificateException) {
            throw ReaderProvisioningRejected("reader certificate is not valid X.509", error)
        }
        validate(chain)
        store.save(chain.joinToString("\n") { Base64.getEncoder().encodeToString(it.encoded) })
        return chain
    }

    /** The stored, still-valid chain or `null` when unprovisioned, expired or no longer matching the key. */
    @Synchronized
    fun provisionedChain(): List<X509Certificate>? {
        val stored = store.load()?.takeIf(String::isNotBlank) ?: return null
        return runCatching {
            stored.lineSequence().filter(String::isNotBlank)
                .map { X509Certificates.parse(Base64.getDecoder().decode(it.trim())) }
                .toList()
                .also(::validate)
        }.getOrNull()
    }

    fun signer(): ReaderRequestSigner? {
        val chain = provisionedChain() ?: return null
        return runCatching {
            ReaderRequestSigner.provisioned(
                keys = keys,
                alias = alias,
                chain = chain,
                clock = clock,
                readerAccessPolicy = readerAccessPolicy,
                plannedTeardown = plannedTeardown,
                expectedIntendedUse = expectedIntendedUse,
                requiredAttributes = requiredAttributes,
            )
        }.getOrNull()
    }

    @Synchronized
    fun reset() {
        store.clear()
        keys.delete(alias)
    }

    private fun validate(chain: List<X509Certificate>) {
        if (chain.size !in 2..4) throw ReaderProvisioningRejected("reader chain must contain the leaf and its issuing root")
        val key = keys.open(alias) ?: throw ReaderProvisioningRejected("reader key is not provisioned on this device")
        val now = runCatching { clock() }.getOrNull()
            ?: throw ReaderProvisioningRejected("trusted time is unavailable")
        val at = Date.from(now)
        val approvedRoots = runCatching { approvedAccessRoots() }.getOrNull().orEmpty()
        rejectUnless(approvedRoots.isNotEmpty()) { "no approved RP access CA is configured" }
        val leaf = chain.first()
        rejectUnless(leaf.publicKey.encoded.contentEquals(key.publicKey.encoded)) { "reader certificate does not certify this device's reader key" }
        val leafNotBefore = leaf.notBefore.toInstant()
        val leafNotAfter = leaf.notAfter.toInstant()
        rejectUnless(leafNotBefore.isBefore(leafNotAfter) && Duration.between(leafNotBefore, leafNotAfter) <= MAX_LEAF_VALIDITY) {
            "reader certificate lifetime exceeds 30-day maximum"
        }
        val issuerNotAfter = chain[1].notAfter.toInstant()
        rejectUnless(!leafNotAfter.isAfter(issuerNotAfter)) {
            "reader certificate notAfter exceeds issuer notAfter"
        }
        runCatching { plannedTeardown() }.getOrNull()?.let { teardown ->
            rejectUnless(!leafNotAfter.isAfter(teardown)) {
                "reader certificate notAfter exceeds planned environment teardown"
            }
        }
        rejectUnless(runCatching { leaf.checkValidity(at) }.isSuccess) { "reader certificate is not currently valid" }
        rejectUnless(leaf.basicConstraints < 0) { "reader certificate must be an end-entity certificate" }
        rejectUnless(leaf.keyUsage?.getOrNull(0) == true) { "reader certificate lacks digitalSignature" }
        rejectUnless(leaf.extendedKeyUsage.orEmpty().any { it in admittedReaderEkus }) { "reader certificate lacks the reader-authentication EKU" }
        rejectUnless(!leaf.hasUnsupportedCriticalExtension()) { "reader certificate has an unsupported critical extension" }
        rejectUnless(leaf.sigAlgOID == X509Certificates.ECDSA_SHA256_OID) { "reader certificate is not ES256-signed" }
        for (i in 0 until chain.lastIndex) {
            val issuer = chain[i + 1]
            rejectUnless(runCatching { issuer.checkValidity(at) }.isSuccess) { "reader issuer is not currently valid" }
            rejectUnless(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true) { "reader issuer is not a CA" }
            rejectUnless(chain[i].issuerX500Principal == issuer.subjectX500Principal) { "reader chain is broken" }
            rejectUnless(runCatching { chain[i].verify(issuer.publicKey) }.isSuccess) { "reader chain signature is invalid" }
        }
        val root = chain.last()
        rejectUnless(root.subjectX500Principal == root.issuerX500Principal && runCatching { root.verify(root.publicKey) }.isSuccess) {
            "reader chain must end at a self-signed root"
        }
        rejectUnless(approvedRoots.any { it.encoded.contentEquals(root.encoded) }) {
            "reader chain root is not an approved RP access CA"
        }
        val rawPolicy = runCatching { readerAccessPolicy() }.getOrNull()
            ?: throw ReaderProvisioningRejected("reader access CRL and active RP registration policy are unavailable")
        val boundPolicy = if (rawPolicy.expectedIntendedUse == null) {
            rawPolicy.copy(expectedIntendedUse = expectedIntendedUse)
        } else {
            rejectUnless(rawPolicy.expectedIntendedUse == expectedIntendedUse) {
                "reader access policy intended use does not match verifier profile"
            }
            rawPolicy
        }
        try {
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = boundPolicy,
                leaf = leaf,
                leafIssuer = chain[1],
                requestedAttributes = requiredAttributes,
                now = now,
            )
        } catch (error: RuntimeException) {
            throw ReaderProvisioningRejected("reader access CRL or RP registration policy rejected: ${error.message}", error)
        }
    }

    private inline fun rejectUnless(condition: Boolean, message: () -> String) {
        if (!condition) throw ReaderProvisioningRejected(message())
    }

    private fun rdn(oid: String, value: String): ByteArray =
        DerEncoding.set(DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.utf8(value)))

    companion object {
        const val DEFAULT_ALIAS = "bgow.verifier.readerauth.provisioned.v1"
        const val DEFAULT_INTENDED_USE = "SYNTHETIC_AGE_OVER_18_CHECK"
        val MAX_LEAF_VALIDITY: Duration = Duration.ofDays(30)
        private const val COMMON_NAME_OID = "2.5.4.3"
        private const val ORGANIZATION_OID = "2.5.4.10"
        private const val KEY_USAGE_OID = "2.5.29.15"
        private const val EXTENDED_KEY_USAGE_OID = "2.5.29.37"
        private const val EXTENSION_REQUEST_OID = "1.2.840.113549.1.9.14"
        private val PEM_BLOCK = Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----")

        fun pem(label: String, der: ByteArray): String =
            "-----BEGIN $label-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END $label-----\n"
    }
}

/** Android Keystore implementation: StrongBox when available, otherwise TEE; hardware-backed or refused. */
class AndroidReaderProvisioningKeyStore(
    private val reader: AndroidReaderAuthKeyStore = AndroidReaderAuthKeyStore(),
) : ReaderProvisioningKeyStore {
    override fun open(alias: String): ReaderAuthKey? = reader.open(alias)

    @Synchronized
    override fun generate(alias: String): ReaderAuthKey {
        open(alias)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            generator.initialize(spec(strongBox = true))
            generator.generateKeyPair()
        } catch (_: StrongBoxUnavailableException) {
            generator.initialize(spec(strongBox = false))
            generator.generateKeyPair()
        }
        return checkNotNull(open(alias)) { "reader key could not be created in secure hardware" }
    }

    override fun delete(alias: String) {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
    }
}
