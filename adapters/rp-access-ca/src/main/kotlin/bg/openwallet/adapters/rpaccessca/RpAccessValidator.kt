package bg.openwallet.adapters.rpaccessca

import java.math.BigInteger
import java.security.cert.CertPathValidator
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathChecker
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils

internal data class ValidationEnforcement(
    val rootPin: Boolean = true,
    val rootProfile: Boolean = true,
    val leafSignatureAlgorithm: Boolean = true,
    val leafCurve: Boolean = true,
    val leafValidity: Boolean = true,
    val leafBasicConstraints: Boolean = true,
    val certificateSerial: Boolean = true,
    val keyUsage: Boolean = true,
    val extendedKeyUsage: Boolean = true,
    val authorityKeyIdentifier: Boolean = true,
    val subjectKeyIdentifier: Boolean = true,
    val distributionPoint: Boolean = true,
    val commonName: Boolean = true,
    val keyBinding: Boolean = true,
    val rpBinding: Boolean = true,
    val purpose: Boolean = true,
    val crlSignature: Boolean = true,
    val crlProfile: Boolean = true,
    val crlFreshness: Boolean = true,
    val crlRollback: Boolean = true,
    val status: Boolean = true,
    val time: Boolean = true,
)

enum class ValidationFinding {
    MALFORMED,
    WRONG_ROOT,
    WRONG_ROOT_PROFILE,
    WRONG_CHAIN,
    WRONG_SIGNATURE_ALGORITHM,
    WRONG_CURVE,
    WRONG_VALIDITY,
    WRONG_BASIC_CONSTRAINTS,
    WRONG_SERIAL,
    WRONG_KEY_USAGE,
    WRONG_EKU,
    WRONG_AKI,
    WRONG_SKI,
    WRONG_DISTRIBUTION_POINT,
    WRONG_CN,
    WRONG_KEY,
    WRONG_RP,
    WRONG_PURPOSE,
    WRONG_CRL_SIGNATURE,
    WRONG_CRL_PROFILE,
    STALE_CRL,
    CRL_ROLLBACK,
    REVOKED,
    EXPIRED,
    WRONG_ACTOR,
    WRONG_NAMESPACE,
    WRONG_DOMAIN,
    UNPUBLISHED_CHAIN,
}

data class ValidationResult(val valid: Boolean, val finding: ValidationFinding?) {
    companion object {
        fun valid(): ValidationResult = ValidationResult(true, null)
        fun invalid(finding: ValidationFinding): ValidationResult = ValidationResult(false, finding)
    }
}

/** Local-only verifier. It has no network collaborator and consumes complete signed bytes. */
class RpAccessValidator(
    expectedRootDer: ByteArray,
    /**
     * Published FULL leaf-certificate digests. `null` keeps the inherited
     * behavior, where publication is not part of this boundary. A non-null set
     * makes an unpublished chain a refusal before the request is accepted.
     */
    publishedLeafDerSha256: Set<String>? = null,
) {
    private val expectedRootDer: ByteArray = expectedRootDer.clone()
    private val publishedLeaves: Set<String>? = publishedLeafDerSha256?.toSet()
    private val highestCrl = ConcurrentHashMap<String, Pair<BigInteger, String>>()

    fun validate(
        leafDer: ByteArray,
        presentedRootDer: ByteArray,
        crlDer: ByteArray,
        reference: AccessCertificateReference,
        expectedProfileId: String,
        expectedRunId: String,
        expectedBinding: RpBinding,
        expectedPurpose: AccessPurpose,
        expectedLeafKeyId: String,
        expectedKeySpki: ByteArray,
        now: Instant,
        expectedActor: OnlineActor? = null,
    ): ValidationResult = validateWithEnforcement(
        leafDer,
        presentedRootDer,
        crlDer,
        reference,
        expectedProfileId,
        expectedRunId,
        expectedBinding,
        expectedPurpose,
        expectedLeafKeyId,
        expectedKeySpki,
        now,
        ValidationEnforcement(),
        expectedActor,
    )

    @Synchronized
    internal fun validateWithEnforcement(
        leafDer: ByteArray,
        presentedRootDer: ByteArray,
        crlDer: ByteArray,
        reference: AccessCertificateReference,
        expectedProfileId: String,
        expectedRunId: String,
        expectedBinding: RpBinding,
        expectedPurpose: AccessPurpose,
        expectedLeafKeyId: String,
        expectedKeySpki: ByteArray,
        now: Instant,
        enforcement: ValidationEnforcement,
        expectedActor: OnlineActor? = null,
    ): ValidationResult {
        // Snapshot every caller-owned byte sequence before parsing or comparing it.
        // This keeps mutable arrays from becoming ambient validator state or changing
        // meaning while the validation operation is in progress.
        val leafDerSnapshot = leafDer.clone()
        val presentedRootDerSnapshot = presentedRootDer.clone()
        val crlDerSnapshot = crlDer.clone()
        val expectedKeySpkiSnapshot = expectedKeySpki.clone()
        try {
            val leaf = tryParseCertificate(leafDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)
            val presentedRoot = tryParseCertificate(presentedRootDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)

            if (enforcement.rootPin && !presentedRootDerSnapshot.contentEquals(expectedRootDer)) return ValidationResult.invalid(ValidationFinding.WRONG_ROOT)
            try {
                leaf.verify(presentedRoot.publicKey)
                presentedRoot.verify(presentedRoot.publicKey)
                val path = CertificateFactory.getInstance("X.509").generateCertPath(listOf(leaf))
                val parameters = PKIXParameters(setOf(TrustAnchor(presentedRoot, null))).apply {
                    isRevocationEnabled = false
                    date = Date.from(if (enforcement.time) now else leaf.notBefore.toInstant().plusSeconds(1))
                    addCertPathChecker(LeafBindingExtensionChecker())
                }
                CertPathValidator.getInstance("PKIX").validate(path, parameters)
            } catch (_: Exception) {
                return ValidationResult.invalid(if (enforcement.time && (now < leaf.notBefore.toInstant() || now > leaf.notAfter.toInstant())) ValidationFinding.EXPIRED else ValidationFinding.WRONG_CHAIN)
            }

            val signedRoot = rootBinding(presentedRoot) ?: return ValidationResult.invalid(ValidationFinding.WRONG_ROOT_PROFILE)
            if (enforcement.rootProfile && !validRootProfile(presentedRoot, signedRoot, expectedProfileId, expectedRunId)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_ROOT_PROFILE)
            }
            val signedLeaf = leafBinding(leaf) ?: return ValidationResult.invalid(ValidationFinding.WRONG_RP)
            val crl = tryParseCrl(crlDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)

            if (enforcement.leafSignatureAlgorithm && leaf.sigAlgOID != ECDSA_SHA256_OID) return ValidationResult.invalid(ValidationFinding.WRONG_SIGNATURE_ALGORITHM)
            if (enforcement.leafCurve && !isP256(leaf.publicKey)) return ValidationResult.invalid(ValidationFinding.WRONG_CURVE)
            val certificateDuration = Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant())
            val maximumLeafNotAfter = minOf(signedRoot.teardown, presentedRoot.notAfter.toInstant())
            if (enforcement.leafValidity && (
                    certificateDuration > MAX_LEAF_VALIDITY ||
                        !leaf.notBefore.toInstant().isBefore(leaf.notAfter.toInstant()) ||
                        leaf.notBefore.toInstant() < presentedRoot.notBefore.toInstant() ||
                        leaf.notAfter.toInstant() > maximumLeafNotAfter
                    )
            ) {
                return ValidationResult.invalid(ValidationFinding.WRONG_VALIDITY)
            }
            if (enforcement.leafBasicConstraints && !hasRequiredCaFalseBasicConstraints(leaf)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_BASIC_CONSTRAINTS)
            }
            if (enforcement.certificateSerial && !hasPositive128BitSerial(leaf)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_SERIAL)
            }
            if (enforcement.keyUsage && (!exactDigitalSignature(leaf) || Extension.keyUsage.id !in leaf.criticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_KEY_USAGE)
            if (enforcement.extendedKeyUsage && (!exactEku(leaf) || Extension.extendedKeyUsage.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_EKU)
            if (enforcement.authorityKeyIdentifier && (!akiMatches(leaf, presentedRoot) || Extension.authorityKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_AKI)
            if (enforcement.subjectKeyIdentifier && (!skiMatchesPublicKey(leaf) || Extension.subjectKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_SKI)
            if (enforcement.distributionPoint && crlDistributionPoint(leaf) != crlDistributionPoint(expectedRunId)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_DISTRIBUTION_POINT)
            }
            val expectedCn = "$expectedRunId:${expectedBinding.rpId}"
            if (enforcement.commonName && commonName(leaf) != expectedCn) return ValidationResult.invalid(ValidationFinding.WRONG_CN)

            if (signedLeaf.accessProfile != ACCESS_PROFILE || signedLeaf.profileId != expectedProfileId || signedLeaf.runId != expectedRunId ||
                reference.profileId != signedLeaf.profileId || reference.runId != signedLeaf.runId || reference.issuerKeyId != CA_KEY_ID ||
                reference.leafDerSha256 != sha256(leafDerSnapshot) || reference.leafSpkiSha256 != sha256(leaf.publicKey.encoded) ||
                reference.serialHex != leaf.serialNumber.toString(16) || reference.subjectCn != commonName(leaf) ||
                reference.notBefore != leaf.notBefore.toInstant() || reference.notAfter != leaf.notAfter.toInstant() ||
                reference.crlDistributionPoint != crlDistributionPoint(expectedRunId) || reference.leafKeyId != signedLeaf.leafKeyId ||
                reference.binding != signedLeaf.binding || certificateChannel(reference.purpose) != signedLeaf.channel) {
                return ValidationResult.invalid(ValidationFinding.WRONG_RP)
            }
            // Actor separation is evaluated on the signed certificate, not on
            // caller-supplied metadata: another admitted actor's leaf, a leaf issued
            // under the parent single-signer branch and a wrong namespace or
            // authority are each refused before an online request may be accepted.
            val actorBinding = actorBinding(leaf)
            if (expectedActor != null && expectedActor != E2E_ONLINE_ACTOR) {
                if (actorBinding == null || actorBinding.actorId != expectedActor.actorId) {
                    return ValidationResult.invalid(ValidationFinding.WRONG_ACTOR)
                }
                if (actorBinding.purpose != expectedActor.purpose) return ValidationResult.invalid(ValidationFinding.WRONG_PURPOSE)
                if (actorBinding.namespace != expectedActor.namespace) return ValidationResult.invalid(ValidationFinding.WRONG_NAMESPACE)
                if (actorBinding.domain != expectedActor.domain) return ValidationResult.invalid(ValidationFinding.WRONG_DOMAIN)
            } else if (ACTOR_BINDING_EXTENSION_OID in leaf.criticalExtensionOIDs.orEmpty()) {
                return ValidationResult.invalid(ValidationFinding.WRONG_ACTOR)
            }
            if (!validChannelKeyShape(signedLeaf.channel, signedLeaf.leafKeyId, expectedActor ?: E2E_ONLINE_ACTOR)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_KEY)
            }
            publishedLeaves?.let { published ->
                if (sha256(leafDerSnapshot) !in published) return ValidationResult.invalid(ValidationFinding.UNPUBLISHED_CHAIN)
            }
            if (enforcement.keyBinding && (
                    signedLeaf.leafKeyId != expectedLeafKeyId ||
                        !leaf.publicKey.encoded.contentEquals(expectedKeySpkiSnapshot) ||
                        reference.leafSpkiSha256 != sha256(expectedKeySpkiSnapshot)
                    )
            ) {
                return ValidationResult.invalid(ValidationFinding.WRONG_KEY)
            }
            if (enforcement.rpBinding && signedLeaf.binding != expectedBinding) return ValidationResult.invalid(ValidationFinding.WRONG_RP)
            if (enforcement.purpose && signedLeaf.channel != certificateChannel(expectedPurpose)) {
                return ValidationResult.invalid(ValidationFinding.WRONG_PURPOSE)
            }

            if (enforcement.crlSignature) {
                try {
                    crl.verify(presentedRoot.publicKey)
                } catch (_: Exception) {
                    return ValidationResult.invalid(ValidationFinding.WRONG_CRL_SIGNATURE)
                }
            }
            val crlNumber = crlNumber(crl)
            if (enforcement.crlProfile && (
                    crl.version != 2 ||
                        crlNumber == null ||
                        !crl.issuerX500Principal.equals(presentedRoot.subjectX500Principal) ||
                        crl.sigAlgOID != ECDSA_SHA256_OID ||
                        !crlAkiMatches(crl, presentedRoot) ||
                        !crl.criticalExtensionOIDs.isNullOrEmpty() ||
                        hasCriticalEntryExtensions(crl)
                    )
            ) {
                return ValidationResult.invalid(ValidationFinding.WRONG_CRL_PROFILE)
            }
            if (enforcement.crlFreshness && (crl.nextUpdate == null || Duration.between(crl.thisUpdate.toInstant(), crl.nextUpdate.toInstant()) > MAX_CRL_VALIDITY || now < crl.thisUpdate.toInstant() || now >= crl.nextUpdate.toInstant())) {
                return ValidationResult.invalid(ValidationFinding.STALE_CRL)
            }
            val leafRevoked = enforcement.status && crl.isRevoked(leaf)
            val leafExpired = enforcement.time && (now < leaf.notBefore.toInstant() || now >= leaf.notAfter.toInstant())
            if (crlNumber != null) {
                val namespace = "$expectedProfileId\u0000$expectedRunId\u0000${presentedRoot.subjectX500Principal.name}"
                val digest = sha256(crlDerSnapshot)
                var rollback = false
                highestCrl.compute(namespace) { _, current ->
                    if (enforcement.crlRollback && current != null &&
                        (crlNumber < current.first || (crlNumber == current.first && digest != current.second))
                    ) {
                        rollback = true
                        current
                    } else if (current == null || crlNumber > current.first) {
                        crlNumber to digest
                    } else {
                        current
                    }
                }
                if (rollback) return ValidationResult.invalid(ValidationFinding.CRL_ROLLBACK)
            }
            if (leafRevoked) return ValidationResult.invalid(ValidationFinding.REVOKED)
            if (leafExpired) return ValidationResult.invalid(ValidationFinding.EXPIRED)
            return ValidationResult.valid()
        } catch (_: Exception) {
            // No semantically malformed presenter-supplied certificate, CRL or extension
            // may escape the typed validation boundary.
            return ValidationResult.invalid(ValidationFinding.MALFORMED)
        }
    }
}

private fun validRootProfile(
    root: X509Certificate,
    binding: RootCertificateBinding,
    expectedProfileId: String,
    expectedRunId: String,
): Boolean = try {
    val runDuration = Duration.between(binding.runStart, binding.teardown)
    val expectedNotAfter = binding.teardown.plus(ROOT_PUBLICATION_TAIL)
    binding.accessProfile == ACCESS_PROFILE && binding.profileId == expectedProfileId && binding.runId == expectedRunId &&
        runDuration > Duration.ofHours(24) && runDuration <= Duration.ofDays(30) &&
        root.notBefore.toInstant() == binding.runStart && root.notAfter.toInstant() == expectedNotAfter &&
        ROOT_BINDING_EXTENSION_OID in root.criticalExtensionOIDs.orEmpty() &&
        root.basicConstraints == 0 && root.sigAlgOID == ECDSA_SHA256_OID && isP256(root.publicKey) &&
        root.subjectX500Principal == root.issuerX500Principal &&
        root.keyUsage?.let { usage ->
            usage.size >= 7 && usage[5] && usage[6] &&
                usage.indices.filter { index -> index != 5 && index != 6 }.none { index -> usage[index] }
        } == true
} catch (_: Exception) {
    false
}

private data class RootCertificateBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
)

private data class LeafCertificateBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val channel: String,
    val leafKeyId: String,
    val binding: RpBinding,
)

private fun rootBinding(root: X509Certificate): RootCertificateBinding? = try {
    if (ROOT_BINDING_EXTENSION_OID !in root.criticalExtensionOIDs.orEmpty()) return null
    val fields = stringSequence(root, ROOT_BINDING_EXTENSION_OID, 5) ?: return null
    RootCertificateBinding(fields[0], fields[1], fields[2], Instant.parse(fields[3]), Instant.parse(fields[4]))
} catch (_: Exception) {
    null
}

private fun leafBinding(leaf: X509Certificate): LeafCertificateBinding? = try {
    if (LEAF_BINDING_EXTENSION_OID !in leaf.criticalExtensionOIDs.orEmpty()) return null
    val fields = stringSequence(leaf, LEAF_BINDING_EXTENSION_OID, 11) ?: return null
    LeafCertificateBinding(
        accessProfile = fields[0],
        profileId = fields[1],
        runId = fields[2],
        channel = fields[3],
        leafKeyId = fields[4],
        binding = RpBinding(fields[5], fields[6], fields[7], fields[8], fields[9], fields[10]),
    )
} catch (_: Exception) {
    null
}

private class LeafBindingExtensionChecker : PKIXCertPathChecker() {
    override fun init(forward: Boolean) {
        require(!forward) { "forward checking is not supported" }
    }

    override fun isForwardCheckingSupported(): Boolean = false

    override fun getSupportedExtensions(): MutableSet<String> =
        mutableSetOf(LEAF_BINDING_EXTENSION_OID, ACTOR_BINDING_EXTENSION_OID)

    override fun check(certificate: Certificate, unresolvedCriticalExtensions: MutableCollection<String>) {
        if (certificate !is X509Certificate) return
        listOf(LEAF_BINDING_EXTENSION_OID, ACTOR_BINDING_EXTENSION_OID).forEach { oid ->
            if (certificate.getExtensionValue(oid) != null) unresolvedCriticalExtensions.remove(oid)
        }
    }
}

private fun exactDigitalSignature(certificate: X509Certificate): Boolean = try {
    val usage = certificate.keyUsage ?: return false
    usage.isNotEmpty() && usage[0] && usage.indices.drop(1).none { usage[it] }
} catch (_: Exception) {
    false
}

private fun hasRequiredCaFalseBasicConstraints(certificate: X509Certificate): Boolean = try {
    val constraints = extensionValue(certificate, Extension.basicConstraints.id)
        ?.let(BasicConstraints::getInstance)
        ?: return false
    !constraints.isCA && certificate.basicConstraints == -1
} catch (_: Exception) {
    false
}

private fun hasPositive128BitSerial(certificate: X509Certificate): Boolean =
    certificate.serialNumber.signum() > 0 && certificate.serialNumber.bitLength() <= 128

private fun exactEku(certificate: X509Certificate): Boolean = try {
    certificate.extendedKeyUsage == listOf(READER_AUTH_EKU_OID)
} catch (_: Exception) {
    false
}

private fun akiMatches(leaf: X509Certificate, root: X509Certificate): Boolean = try {
    val aki = extensionValue(leaf, Extension.authorityKeyIdentifier.id)?.let(AuthorityKeyIdentifier::getInstance) ?: return false
    val ski = extensionValue(root, Extension.subjectKeyIdentifier.id)?.let(SubjectKeyIdentifier::getInstance) ?: return false
    aki.keyIdentifierOctets.contentEquals(ski.keyIdentifier)
} catch (_: Exception) {
    false
}

private fun skiMatchesPublicKey(leaf: X509Certificate): Boolean = try {
    val actual = extensionValue(leaf, Extension.subjectKeyIdentifier.id)?.let(SubjectKeyIdentifier::getInstance) ?: return false
    val expected = JcaX509ExtensionUtils()
        .createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(leaf.publicKey.encoded))
    actual.keyIdentifier.contentEquals(expected.keyIdentifier)
} catch (_: Exception) {
    false
}

private fun extensionValue(certificate: X509Certificate, oid: String): ASN1Primitive? = try {
    val outer = certificate.getExtensionValue(oid) ?: return null
    ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(outer).octets)
} catch (_: Exception) {
    null
}

private fun stringSequence(certificate: X509Certificate, oid: String, expectedSize: Int): List<String>? = try {
    val sequence = ASN1Sequence.getInstance(extensionValue(certificate, oid) ?: return null)
    if (sequence.size() != expectedSize) return null
    sequence.map { element -> DERUTF8String.getInstance(element).string }
} catch (_: Exception) {
    null
}

internal fun certificateChannel(purpose: AccessPurpose): String = when (purpose) {
    AccessPurpose.ONLINE_OPENID4VP -> ONLINE_CHANNEL
    AccessPurpose.PROXIMITY_READER_AUTH -> READER_AUTH_CHANNEL
}

private fun validChannelKeyShape(channel: String, leafKeyId: String, actor: OnlineActor): Boolean = when (channel) {
    ONLINE_CHANNEL -> leafKeyId.startsWith("${actor.keyId}.")
    READER_AUTH_CHANNEL -> leafKeyId.startsWith("reader-device-local:") && !leafKeyId.startsWith(actor.keyId)
    else -> false
}

private data class ActorCertificateBinding(
    val actorId: String,
    val purpose: String,
    val namespace: String,
    val domain: String,
)

private fun actorBinding(leaf: X509Certificate): ActorCertificateBinding? = try {
    if (ACTOR_BINDING_EXTENSION_OID !in leaf.criticalExtensionOIDs.orEmpty()) {
        null
    } else {
        stringSequence(leaf, ACTOR_BINDING_EXTENSION_OID, 4)
            ?.let { ActorCertificateBinding(it[0], it[1], it[2], it[3]) }
    }
} catch (_: Exception) {
    null
}

private fun crlNumber(crl: X509CRL): BigInteger? = try {
    val outer = crl.getExtensionValue(Extension.cRLNumber.id) ?: return null
    val inner = ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(outer).octets)
    CRLNumber.getInstance(inner).crlNumber.takeIf { it.signum() >= 0 }
} catch (_: Exception) {
    null
}

private fun crlAkiMatches(crl: X509CRL, root: X509Certificate): Boolean = try {
    val outer = crl.getExtensionValue(Extension.authorityKeyIdentifier.id) ?: return false
    val aki = AuthorityKeyIdentifier.getInstance(ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(outer).octets))
    val ski = extensionValue(root, Extension.subjectKeyIdentifier.id)?.let(SubjectKeyIdentifier::getInstance) ?: return false
    aki.keyIdentifierOctets != null && aki.keyIdentifierOctets.contentEquals(ski.keyIdentifier)
} catch (_: Exception) {
    false
}

private fun hasCriticalEntryExtensions(crl: X509CRL): Boolean =
    crl.revokedCertificates.orEmpty().any { entry ->
        !entry.criticalExtensionOIDs.isNullOrEmpty() || entry.hasUnsupportedCriticalExtension()
    }

private fun crlDistributionPoint(certificate: X509Certificate): String? = try {
    val primitive = extensionValue(certificate, Extension.cRLDistributionPoints.id) ?: return null
    val points = org.bouncycastle.asn1.x509.CRLDistPoint.getInstance(primitive).distributionPoints
    if (points.size != 1) return null
    val names = GeneralNames.getInstance(points.single().distributionPoint.name).names
    if (names.size != 1 || names.single().tagNo != GeneralName.uniformResourceIdentifier) return null
    names.single().name.toString()
} catch (_: Exception) {
    null
}

private fun commonName(certificate: X509Certificate): String? = try {
    X500Name.getInstance(certificate.subjectX500Principal.encoded)
        .getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)
        .singleOrNull()?.first?.value?.toString()
} catch (_: Exception) {
    null
}

private fun tryParseCertificate(der: ByteArray): X509Certificate? = try {
    parseCertificate(der)
} catch (_: Exception) {
    null
}

private fun tryParseCrl(der: ByteArray): X509CRL? = try {
    CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL
} catch (_: Exception) {
    null
}
