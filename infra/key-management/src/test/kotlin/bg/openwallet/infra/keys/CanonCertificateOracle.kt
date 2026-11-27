package bg.openwallet.infra.keys

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathChecker
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Date
import kotlin.system.exitProcess

/**
 * Independent canonical oracle of the seventeen run certificates (BGOW-001.169 AC 7) and, where the SPIRE and transport
 * roots are supplied, of the nine-root set. It shares nothing with the certificate plan, its builder or their encoder:
 * every requirement is parsed now from the baseline profile or restated from a literal of an accepted consumer
 * verifier, and each such literal is guarded by exact-text presence only (no line number, file hash or builder anchor).
 * When a guarded verifier literal legitimately changes, the successor re-points it here through the manager-owned route.
 * A refusal names the subject and the one property that failed.
 */
internal class CanonCertificateOracle(repository: Path) {
    private val profile = Files.readAllLines(repository.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
    private val direct = block("direct_p256_certificate_profile")
    private val iaca = block("synthetic_iaca")
    private val documentSigner = block("document_signer")
    private val caMaxDays = number(global("lifetime_days_maximum"))
    private val caTailDays = Regex("PLUS_FINAL_(\\d+)_DAY").find(global("validity", "EXACT_TEMPLATE_SPECIFIC"))!!
        .groupValues[1].toLong()
    private val statusTailDays = Regex("^EXACT_PLANNED_ENVIRONMENT_TEARDOWN_PLUS_(\\d+)_DAYS$")
        .find(global("root_and_leaf_not_after"))!!.groupValues[1].toLong()
    private val iacaDays = number(scalar(iaca, "validity_days"))
    private val documentSignerDays = number(scalar(documentSigner, "validity_days"))
    private val serialBits = Regex("^POSITIVE_(\\d+)_BIT_").find(scalar(direct, "certificate_serial"))!!.groupValues[1].toInt()
    private val crlTemplate = scalar(block("document_signer_status"), "distribution_point_template")
    private val documentTypes = block("document_types").let {
        mapOf("pid-mdoc-document-signer" to scalar(it, "pid"), "poa-mdoc-document-signer" to scalar(it, "proof_of_age"))
    }
    private val rootUsage = bits(items(direct, "root_key_usage"))
    private val leafUsage = bits(items(direct, "leaf_key_usage"))

    init {
        GUARDED_VERIFIER_LITERALS.forEach { (file, text) ->
            check(Files.readString(repository.resolve(file)).contains(text)) { "verifier literal drifted: $file: $text" }
        }
        check(global("root_and_leaf_not_before") == "EXACT_RUN_START" &&
            scalar(direct, "root_basic_constraints") == "CA_TRUE_PATH_LENGTH_ZERO" &&
            scalar(direct, "leaf_basic_constraints") == "CA_FALSE" &&
            scalar(direct, "authority_key_identifier") == "REQUIRED_MATCH_ROOT_SUBJECT_KEY_IDENTIFIER" &&
            scalar(direct, "subject_key_identifier") == "REQUIRED" &&
            scalar(iaca, "basic_constraints") == "CA_TRUE_PATH_LEN_0" && bits(items(iaca, "key_usage")) == rootUsage &&
            scalar(documentSigner, "basic_constraints") == "CA_FALSE" && bits(items(documentSigner, "key_usage")) == leafUsage &&
            scalar(documentSigner, "validity_cap") == "MIN_NOT_BEFORE_PLUS_30_DAYS_ENVIRONMENT_TEARDOWN_AND_ISSUER_NOT_AFTER" &&
            number(scalar(direct, "root_maximum_validity_days")) == caMaxDays &&
            number(scalar(direct, "leaf_maximum_validity_days")) == caMaxDays) { "baseline certificate profile changed" }
    }

    /**
     * [certificates] and [subjectSpkis] are keyed by logical key id; [rpBinding] is the six RP registry-fixture strings of
     * verifier-request-signer; [extraRoots] the SPIRE and transport root DER when the nine-root set is checked.
     */
    fun check(profileId: String, runId: String, runStart: Instant, teardown: Instant,
              certificates: Map<String, ByteArray>, subjectSpkis: Map<String, ByteArray>, rpBinding: List<String>,
              extraRoots: List<ByteArray> = emptyList()) {
        if (certificates.keys != ISSUERS.keys) fail("plan", "subject set")
        val parsed = certificates.mapValues { (subject, der) ->
            runCatching { CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate }
                .getOrElse { fail(subject, "parse") }
        }
        for ((subject, certificate) in parsed) {
            val issuerId = ISSUERS.getValue(subject)
            val root = subject == issuerId
            val issuer = parsed.getValue(issuerId)
            fun require(ok: Boolean, property: String) { if (!ok) fail(subject, property) }
            require(certificate.version == 3, "version")
            require(certificate.sigAlgOID == ECDSA_WITH_SHA256 && certificate.sigAlgParams == null, "signature algorithm")
            require((certificate.publicKey as? ECPublicKey)?.params?.order == P256_ORDER, "curve")
            require(certificate.publicKey.encoded.contentEquals(subjectSpkis[subject]), "SPKI")
            require(certificate.serialNumber.signum() > 0 && certificate.serialNumber.bitLength() in 120..serialBits, "serial")
            require(commonName(certificate.subjectX500Principal.encoded) == expectedName(subject, runId, rpBinding), "subject name")
            require(commonName(certificate.issuerX500Principal.encoded) == expectedName(issuerId, runId, rpBinding), "issuer name")
            val notBefore = certificate.notBefore.toInstant()
            val notAfter = certificate.notAfter.toInstant()
            require(notBefore == runStart, "notBefore")
            val maximumDays = when (subject) {
                in documentTypes -> documentSignerDays
                RP_LEAF -> MAX_LEAF_VALIDITY_DAYS
                else -> caMaxDays
            }
            require(notBefore < notAfter && Duration.between(notBefore, notAfter) <= Duration.ofDays(maximumDays), "interval")
            val issuerNotAfter = issuer.notAfter.toInstant()
            require(when (subject) {
                "wp-wua-root-ca", "pid-jwt-root-ca", "device-signing-ca" ->
                    notAfter >= teardown && notAfter <= teardown.plus(Duration.ofDays(caTailDays))
                "pid-mdoc-iaca", "poa-mdoc-iaca" -> notAfter == runStart.plus(Duration.ofDays(iacaDays))
                "rp-access-ca" -> notAfter == teardown.plus(Duration.ofDays(ROOT_PUBLICATION_TAIL_DAYS))
                "status-root-ca", in STATUS_LEAVES -> notAfter == teardown.plus(Duration.ofDays(statusTailDays))
                in documentTypes -> notAfter == minOf(notBefore.plus(Duration.ofDays(documentSignerDays)), teardown, issuerNotAfter)
                RP_LEAF -> notAfter == minOf(notBefore.plus(Duration.ofDays(MAX_LEAF_VALIDITY_DAYS)), teardown, issuerNotAfter)
                else -> notAfter == minOf(teardown, issuerNotAfter)
            }, "notAfter")
            val critical = setOf(BASIC_CONSTRAINTS, KEY_USAGE) + when (subject) {
                "rp-access-ca" -> setOf(ROOT_BINDING)
                RP_LEAF -> setOf(LEAF_BINDING)
                else -> emptySet()
            }
            val nonCritical = setOf(SUBJECT_KEY_ID, AUTHORITY_KEY_ID) +
                (if (subject in documentTypes || subject == RP_LEAF) setOf(CRL_DISTRIBUTION_POINTS) else emptySet()) +
                (if (subject == RP_LEAF) setOf(EXTENDED_KEY_USAGE) else emptySet())
            require(certificate.criticalExtensionOIDs.orEmpty() == critical &&
                certificate.nonCriticalExtensionOIDs.orEmpty() == nonCritical, "extensions")
            if (root) require(certificate.basicConstraints == 0, "pathlen")
            else require(certificate.basicConstraints == -1 && certificate.getExtensionValue(BASIC_CONSTRAINTS) != null,
                "basic constraints")
            require(certificate.keyUsage?.withIndex()?.filter { it.value }?.map { it.index }?.toSet() ==
                (if (root) rootUsage else leafUsage), "key usage")
            if (subject == RP_LEAF) require(certificate.extendedKeyUsage == listOf(READER_AUTH_EKU), "EKU")
            require(runCatching { Asn1.value(extension(certificate, SUBJECT_KEY_ID)!!, 0x04)
                .contentEquals(keyIdentifier(certificate)) }.getOrDefault(false), "SKI")
            require(runCatching { Asn1.value(Asn1.items(extension(certificate, AUTHORITY_KEY_ID)!!, 0x30).single(), 0x80)
                .contentEquals(keyIdentifier(issuer)) }.getOrDefault(false), "AKI")
            val crl = when (subject) {
                in documentTypes -> crlTemplate.replace("{document_type}", documentTypes.getValue(subject)).replace("{run_id}", runId)
                RP_LEAF -> "$RP_CRL_PREFIX$runId/crl.crl"
                else -> null
            }
            if (crl != null) require(runCatching { distributionPoint(certificate) }.getOrNull() == crl, "CRL distribution point")
            if (subject == "rp-access-ca") require(strings(certificate, ROOT_BINDING) ==
                listOf(ACCESS_PROFILE, profileId, runId, runStart.toString(), teardown.toString()), "root binding")
            if (subject == RP_LEAF) require(strings(certificate, LEAF_BINDING) == listOf(ACCESS_PROFILE, profileId, runId,
                ONLINE_CHANNEL, "$RP_LEAF." + base64Url(sha256(subjectSpkis.getValue(RP_LEAF)))) + rpBinding, "leaf binding")
            if (root) require(runCatching { certificate.verify(certificate.publicKey) }.isSuccess, "signature")
            else require(runCatching { pkix(certificate, issuer, runStart) }.isSuccess, "path")
        }
        val spkis = parsed.values.map { it.publicKey.encoded.toList() } + extraRoots.map { parse(it).publicKey.encoded.toList() }
        if (spkis.toSet().size != spkis.size) fail("set", "distinct SPKI")
        if (extraRoots.isNotEmpty()) {
            val nine = parsed.filterKeys { ISSUERS[it] == it }.values + extraRoots.map(::parse)
            if (nine.size != 9 || nine.map { it.encoded.toList() }.toSet().size != 9 || nine.any {
                    it.basicConstraints < 0 || it.subjectX500Principal != it.issuerX500Principal ||
                        runCatching { it.verify(it.publicKey) }.isFailure
                }) fail("set", "nine roots")
        }
    }

    private fun pkix(leaf: X509Certificate, root: X509Certificate, at: Instant) {
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            isRevocationEnabled = false
            date = Date.from(at)
            // The consumers' only critical-extension allowance beyond PKIX: the RP leaf binding (RpAccessValidator).
            addCertPathChecker(object : PKIXCertPathChecker() {
                override fun init(forward: Boolean) = Unit
                override fun isForwardCheckingSupported() = false
                override fun getSupportedExtensions() = mutableSetOf(LEAF_BINDING)
                override fun check(certificate: Certificate, unresolved: MutableCollection<String>) { unresolved.remove(LEAF_BINDING) }
            })
        }
        CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509").generateCertPath(listOf(leaf)), parameters)
    }

    private fun expectedName(subject: String, runId: String, rpBinding: List<String>): String = when (subject) {
        "rp-access-ca" -> "BGOW Synthetic RP Access CA $runId"
        "device-signing-ca" -> PADES_ROOT_NAME.removePrefix("CN=")
        RP_LEAF -> "$runId:${rpBinding.first()}"
        else -> "BGOW Synthetic $subject"
    }

    /** The one UTF8String CN of a Name with exactly one RDN of one attribute. */
    private fun commonName(name: ByteArray): String? = runCatching {
        val attribute = Asn1.items(Asn1.items(Asn1.items(name, 0x30).single(), 0x31).single(), 0x30)
        check(attribute.size == 2 && attribute[0].contentEquals(byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)))
        Asn1.value(attribute[1], 0x0c).toString(Charsets.UTF_8)
    }.getOrNull()

    private fun distributionPoint(certificate: X509Certificate): String {
        val point = Asn1.items(Asn1.items(extension(certificate, CRL_DISTRIBUTION_POINTS)!!, 0x30).single(), 0x30).single()
        val fullName = Asn1.items(Asn1.items(point, 0xa0).single(), 0xa0).single()
        return Asn1.value(fullName, 0x86).toString(Charsets.US_ASCII)
    }

    private fun strings(certificate: X509Certificate, oid: String): List<String>? = runCatching {
        Asn1.items(extension(certificate, oid)!!, 0x30).map { Asn1.value(it, 0x0c).toString(Charsets.UTF_8) }
    }.getOrNull()

    /** RFC 5280 method 1 (the consumers' JcaX509ExtensionUtils): SHA-1 of the subjectPublicKey bits. */
    private fun keyIdentifier(certificate: X509Certificate): ByteArray {
        val bits = Asn1.value(Asn1.items(certificate.publicKey.encoded, 0x30)[1], 0x03)
        return MessageDigest.getInstance("SHA-1").digest(bits.copyOfRange(1, bits.size))
    }

    private fun extension(certificate: X509Certificate, oid: String): ByteArray? =
        certificate.getExtensionValue(oid)?.let { Asn1.value(it, 0x04) }

    private fun parse(der: ByteArray) =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

    private fun block(section: String): List<String> {
        val start = profile.indexOfFirst { it.trim() == "$section:" }
        check(start >= 0 && profile.count { it.trim() == "$section:" } == 1) { "baseline section $section" }
        val indent = profile[start].indexOfFirst { !it.isWhitespace() }
        return profile.drop(start + 1).takeWhile { it.isBlank() || it.indexOfFirst { c -> !c.isWhitespace() } > indent }
    }

    private fun scalar(lines: List<String>, key: String): String =
        lines.single { it.trim().startsWith("$key:") }.substringAfter(':').trim().removeSurrounding("\"")

    private fun global(key: String, prefix: String = ""): String =
        scalar(profile.filter { it.trim().startsWith("$key: $prefix") }, key)

    private fun items(lines: List<String>, key: String): List<String> =
        lines.drop(lines.indexOfFirst { it.trim() == "$key:" } + 1).takeWhile { it.trim().startsWith("- ") }
            .map { it.trim().removePrefix("- ") }

    private fun number(value: String): Long = value.toLong()

    private fun bits(names: List<String>): Set<Int> = names.map {
        when (it) {
            "digitalSignature", "DIGITAL_SIGNATURE" -> 0
            "keyCertSign", "KEY_CERT_SIGN" -> 5
            "cRLSign", "CRL_SIGN" -> 6
            else -> error("unknown key usage $it")
        }
    }.toSet()

    private fun fail(subject: String, property: String): Nothing =
        throw IllegalStateException("canon certificate oracle refused $subject: $property")

    /** A minimal definite-length reader, independent of the producer's encoder. */
    private object Asn1 {
        fun value(element: ByteArray, tag: Int): ByteArray {
            check(element.isNotEmpty() && element[0].toInt() and 0xff == tag)
            val (header, length) = header(element, 0)
            check(header + length == element.size)
            return element.copyOfRange(header, element.size)
        }

        fun items(element: ByteArray, tag: Int): List<ByteArray> {
            val body = value(element, tag)
            val out = mutableListOf<ByteArray>()
            var offset = 0
            while (offset < body.size) {
                val (header, length) = header(body, offset)
                check(offset + header + length <= body.size)
                out += body.copyOfRange(offset, offset + header + length)
                offset += header + length
            }
            return out
        }

        private fun header(bytes: ByteArray, offset: Int): Pair<Int, Int> {
            check(offset + 2 <= bytes.size)
            val first = bytes[offset + 1].toInt() and 0xff
            if (first < 0x80) return 2 to first
            val count = first and 0x7f
            check(count in 1..3 && offset + 2 + count <= bytes.size)
            return 2 + count to (0 until count).fold(0) { acc, i -> (acc shl 8) or (bytes[offset + 2 + i].toInt() and 0xff) }
        }
    }

    private companion object {
        const val RP_LEAF = "verifier-request-signer"
        const val ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
        const val BASIC_CONSTRAINTS = "2.5.29.19"
        const val KEY_USAGE = "2.5.29.15"
        const val SUBJECT_KEY_ID = "2.5.29.14"
        const val AUTHORITY_KEY_ID = "2.5.29.35"
        const val CRL_DISTRIBUTION_POINTS = "2.5.29.31"
        const val EXTENDED_KEY_USAGE = "2.5.29.37"
        // Restated from the guarded verifier literals below; never read from the producer.
        const val ROOT_BINDING = "1.3.6.1.4.1.55555.24.1"
        const val LEAF_BINDING = "1.3.6.1.4.1.55555.24.2"
        const val READER_AUTH_EKU = "1.0.18013.5.1.6"
        const val RP_CRL_PREFIX = "https://trust.bg-open-wallet.test/rp-access/"
        const val ACCESS_PROFILE = "SYNTHETIC_WRP_ACCESS_P256"
        const val ONLINE_CHANNEL = "ONLINE_OPENID4VP"
        const val PADES_ROOT_NAME = "CN=synthetic-signing-ca-v1"
        const val MAX_LEAF_VALIDITY_DAYS = 30L
        const val ROOT_PUBLICATION_TAIL_DAYS = 31L
        val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
        val STATUS_LEAVES = setOf("ka-status-signer", "pid-status-signer", "poa-status-signer", "wia-status-signer")
        /** Subject to issuer (a root issues itself): the canonical active trust-domain templates of the profile. */
        val ISSUERS = linkedMapOf(
            "wp-wua-root-ca" to "wp-wua-root-ca", "pid-mdoc-iaca" to "pid-mdoc-iaca", "pid-jwt-root-ca" to "pid-jwt-root-ca",
            "poa-mdoc-iaca" to "poa-mdoc-iaca", "status-root-ca" to "status-root-ca", "rp-access-ca" to "rp-access-ca",
            "device-signing-ca" to "device-signing-ca", "wp-ka-signer" to "wp-wua-root-ca", "wp-wia-signer" to "wp-wua-root-ca",
            "pid-mdoc-document-signer" to "pid-mdoc-iaca", "pid-sd-jwt-signer" to "pid-jwt-root-ca",
            "poa-mdoc-document-signer" to "poa-mdoc-iaca", "ka-status-signer" to "status-root-ca",
            "pid-status-signer" to "status-root-ca", "poa-status-signer" to "status-root-ca",
            "wia-status-signer" to "status-root-ca", RP_LEAF to "rp-access-ca",
        )
        private const val RP = "adapters/rp-access-ca/src/main/kotlin/bg/openwallet/adapters/rpaccessca/RpAccessCa.kt"
        private const val RP_VALIDATOR = "adapters/rp-access-ca/src/main/kotlin/bg/openwallet/adapters/rpaccessca/RpAccessValidator.kt"
        private const val VAL = "services/validation-service/src/main/kotlin/bg/openwallet/validationservice/"
        /** Requirement-bearing verifier and validator text only; never creation or issuance code. */
        val GUARDED_VERIFIER_LITERALS = listOf(
            RP to "internal const val ROOT_BINDING_EXTENSION_OID = \"1.3.6.1.4.1.55555.24.1\"",
            RP to "internal const val LEAF_BINDING_EXTENSION_OID = \"1.3.6.1.4.1.55555.24.2\"",
            RP to "const val READER_AUTH_EKU_OID: String = \"1.0.18013.5.1.6\"",
            RP to "private const val CRL_DP_PREFIX = \"https://trust.bg-open-wallet.test/rp-access/\"",
            RP to "internal fun crlDistributionPoint(runId: String): String = \"\$CRL_DP_PREFIX\$runId/crl.crl\"",
            RP to "const val ACCESS_PROFILE: String = \"SYNTHETIC_WRP_ACCESS_P256\"",
            RP to "internal const val ONLINE_CHANNEL = \"ONLINE_OPENID4VP\"",
            RP to "internal val MAX_LEAF_VALIDITY: Duration = Duration.ofDays(30)",
            RP to "internal val ROOT_PUBLICATION_TAIL: Duration = Duration.ofDays(31)",
            RP_VALIDATOR to "val expectedNotAfter = binding.teardown.plus(ROOT_PUBLICATION_TAIL)",
            RP_VALIDATOR to "root.notBefore.toInstant() == binding.runStart && root.notAfter.toInstant() == expectedNotAfter",
            RP_VALIDATOR to "ROOT_BINDING_EXTENSION_OID in root.criticalExtensionOIDs.orEmpty()",
            RP_VALIDATOR to "root.basicConstraints == 0 && root.sigAlgOID == ECDSA_SHA256_OID && isP256(root.publicKey)",
            RP_VALIDATOR to "usage.size >= 7 && usage[5] && usage[6]",
            RP_VALIDATOR to "val fields = stringSequence(root, ROOT_BINDING_EXTENSION_OID, 5) ?: return null",
            RP_VALIDATOR to "RootCertificateBinding(fields[0], fields[1], fields[2], Instant.parse(fields[3]), Instant.parse(fields[4]))",
            RP_VALIDATOR to "val maximumLeafNotAfter = minOf(signedRoot.teardown, presentedRoot.notAfter.toInstant())",
            RP_VALIDATOR to "certificateDuration > MAX_LEAF_VALIDITY ||",
            RP_VALIDATOR to "leaf.notBefore.toInstant() < presentedRoot.notBefore.toInstant() ||",
            RP_VALIDATOR to "!constraints.isCA && certificate.basicConstraints == -1",
            RP_VALIDATOR to "certificate.serialNumber.signum() > 0 && certificate.serialNumber.bitLength() <= 128",
            RP_VALIDATOR to "usage.isNotEmpty() && usage[0] && usage.indices.drop(1).none { usage[it] }",
            RP_VALIDATOR to "Extension.keyUsage.id !in leaf.criticalExtensionOIDs.orEmpty()",
            RP_VALIDATOR to "certificate.extendedKeyUsage == listOf(READER_AUTH_EKU_OID)",
            RP_VALIDATOR to "Extension.extendedKeyUsage.id !in leaf.nonCriticalExtensionOIDs.orEmpty()",
            RP_VALIDATOR to "aki.keyIdentifierOctets.contentEquals(ski.keyIdentifier)",
            RP_VALIDATOR to "Extension.authorityKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty()",
            RP_VALIDATOR to "Extension.subjectKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty()",
            RP_VALIDATOR to ".createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(leaf.publicKey.encoded))",
            RP_VALIDATOR to "crlDistributionPoint(leaf) != crlDistributionPoint(expectedRunId)",
            RP_VALIDATOR to "val expectedCn = \"\$expectedRunId:\${expectedBinding.rpId}\"",
            RP_VALIDATOR to "val fields = stringSequence(leaf, LEAF_BINDING_EXTENSION_OID, 11) ?: return null",
            RP_VALIDATOR to "channel = fields[3],",
            RP_VALIDATOR to "leafKeyId = fields[4],",
            RP_VALIDATOR to "binding = RpBinding(fields[5], fields[6], fields[7], fields[8], fields[9], fields[10]),",
            RP_VALIDATOR to "ONLINE_CHANNEL -> leafKeyId.startsWith(\"\${actor.keyId}.\")",
            RP_VALIDATOR to "mutableSetOf(LEAF_BINDING_EXTENSION_OID, ACTOR_BINDING_EXTENSION_OID)",
            VAL + "MdocEngine.kt" to "requireRule(ds.basicConstraints < 0,",
            VAL + "MdocEngine.kt" to "dsUsage != null && dsUsage.getOrNull(0) == true && dsUsage.drop(1).none { it }",
            VAL + "MdocEngine.kt" to "requireRule(iaca.basicConstraints == 0 && iacaUsage != null &&",
            VAL + "MdocEngine.kt" to "iacaUsage.getOrNull(5) == true && iacaUsage.getOrNull(6) == true &&",
            VAL + "MdocEngine.kt" to "dsAki.isNotEmpty() && dsSki.isNotEmpty() && iacaSki.isNotEmpty() && dsAki.contentEquals(iacaSki)",
            VAL + "MdocEngine.kt" to "val understoodCritical = setOf(\n            Extension.basicConstraints.id,\n" +
                "            Extension.keyUsage.id,\n            Extension.authorityKeyIdentifier.id,\n" +
                "            Extension.subjectKeyIdentifier.id,\n        )",
            VAL + "MdocEngine.kt" to "certificate.criticalExtensionOIDs.orEmpty().all { it in understoodCritical }",
            VAL + "MdocEngine.kt" to "requireRule(ds.issuerX500Principal == iaca.subjectX500Principal,",
            VAL + "MdocEngine.kt" to "!trustedNow.isBefore(certificate.notBefore.toInstant()) && trustedNow.isBefore(certificate.notAfter.toInstant())",
            VAL + "Primitives.kt" to "val path = CertificateFactory.getInstance(\"X.509\").generateCertPath(chain)",
            VAL + "Primitives.kt" to "val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {",
            VAL + "Primitives.kt" to "CertPathValidator.getInstance(\"PKIX\").validate(path, parameters)",
            VAL + "Primitives.kt" to "requireRule(!at.isBefore(certificate.notBefore.toInstant()),",
            VAL + "Primitives.kt" to "requireRule(at.isBefore(certificate.notAfter.toInstant()),",
            VAL + "WalletAttestationEngine.kt" to
                "val exactStatusExpiry = minOf(request.teardown.plusSeconds(31L * 86_400), request.statusRootNotAfter)",
            VAL + "PadesEngine.kt" to "root.subjectX500Principal.name == \"CN=synthetic-signing-ca-v1\"",
            VAL + "PadesEngine.kt" to "leaf.subjectX500Principal.name == \"CN=Synthetic Test Signer No Identity\"",
            VAL + "PadesEngine.kt" to "Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant()) <= Duration.ofDays(30)",
            VAL + "PadesEngine.kt" to "usage != null && usage.isNotEmpty() && usage[0] && usage.drop(1).none { it }",
            VAL + "PadesEngine.kt" to "leaf.sigAlgOID == X9_ECDSA_SHA256 && root.basicConstraints >= 0 && leaf.basicConstraints < 0",
        )

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
        fun base64Url(bytes: ByteArray): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}

/**
 * Live-smoke entry: `<repository> <dir> <profile-id> <run-id> <run-start> <teardown>`; the directory holds `<id>.der`
 * and `<id>.spki` of the seventeen subjects and `rp-binding.txt` (the six registry-fixture lines).
 */
fun main(args: Array<String>) {
    require(args.size == 6)
    val directory = Path.of(args[1])
    val ids = Files.list(directory).use { paths ->
        paths.map { it.fileName.toString() }.filter { it.endsWith(".der") }.map { it.removeSuffix(".der") }.toList()
    }
    try {
        CanonCertificateOracle(Path.of(args[0])).check(args[2], args[3], Instant.parse(args[4]), Instant.parse(args[5]),
            ids.associateWith { Files.readAllBytes(directory.resolve("$it.der")) },
            ids.associateWith { Files.readAllBytes(directory.resolve("$it.spki")) },
            Files.readAllLines(directory.resolve("rp-binding.txt")))
    } catch (failure: IllegalStateException) {
        System.err.println(failure.message)
        exitProcess(1)
    }
    println("CANON_CERTIFICATE_ORACLE=PASS ${ids.size}")
}
