package bg.openwallet.adapters.rpaccessca

import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import bg.openwallet.infra.keys.WorkloadSvidIssuer
import java.math.BigInteger
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

private val RUN_START: Instant = Instant.parse("2026-08-12T12:00:00Z")
private val TEARDOWN: Instant = RUN_START.plus(Duration.ofDays(2))
private val NOW: Instant = RUN_START.plus(Duration.ofHours(1))
private const val RUN_ID = "run-000000000000000000000001"
private val CANON = CanonicalProfile.load()

private data class CanonicalUseCase(
    val rpId: String,
    val serviceId: String,
    val serviceInstanceId: String,
    val channel: String,
    val intendedUse: String,
    val policyVersion: String,
    val allowedAttributes: List<String>,
) {
    val allowedAttributesSha256: String
        get() {
            val attributes = allowedAttributes.sorted().joinToString(",") { "\"$it\"" }
            val jcs = "{\"allowed_attributes\":[$attributes],\"domain\":\"${CANON.attributesDigestDomain}\"}"
            return independentSha256(jcs.toByteArray(Charsets.UTF_8))
        }
}

private data class CanonicalProfile(
    val profileId: String,
    val accessCaProfile: String,
    val readerAuthEkuOid: String,
    val caKeyId: String,
    val onlineKeyId: String,
    val attributesDigestDomain: String,
    val maximumLeafValidityDays: Long,
    val crlPublishMinutes: Long,
    val crlNextUpdateMinutes: Long,
    val rootTailDays: Long,
    val maximumRootDays: Long,
    val crlDistributionPointTemplate: String,
    val leafBasicConstraints: String,
    val certificateSerial: String,
    val rpValiditySemantics: String,
    val directCertificateProfileValues: Map<String, List<String>>,
    val rpAccessCertificateValues: Map<String, List<String>>,
    val online: CanonicalUseCase,
    val proximity: CanonicalUseCase,
) {
    companion object {
        fun load(): CanonicalProfile {
            val repositoryRoot = Path.of(requireNotNull(System.getProperty("bgow.repository.root")))
            val lines = Files.readAllLines(repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
            fun unquote(value: String): String = value.trim().removeSurrounding("\"")
            fun topLevel(key: String): String = lines.single { it.startsWith("$key:") }.substringAfter(':').let(::unquote)
            fun distinctScalar(key: String): String = lines.mapNotNull { line ->
                val trimmed = line.trim()
                if (trimmed.startsWith("$key:")) unquote(trimmed.substringAfter(':')) else null
            }.filter { it.isNotEmpty() }.distinct().single()
            fun block(start: Int, indentation: Int): List<String> {
                val end = (start + 1 until lines.size).firstOrNull { index ->
                    val line = lines[index]
                    line.isNotBlank() && line.indexOfFirst { !it.isWhitespace() } <= indentation
                } ?: lines.size
                return lines.subList(start, end)
            }
            fun scalar(rows: List<String>, key: String): String = rows.single { it.trim().startsWith("$key:") }
                .substringAfter(':').let(::unquote)
            fun namedSection(name: String): List<String> {
                val start = lines.indexOfFirst { it.trim() == "$name:" }
                requireThat(start >= 0) { "missing canonical section $name" }
                return block(start, lines[start].indexOfFirst { !it.isWhitespace() })
            }
            fun immediateValues(rows: List<String>): Map<String, List<String>> {
                val parentIndent = rows.first().indexOfFirst { !it.isWhitespace() }
                val entries = linkedMapOf<String, MutableList<String>>()
                var activeKey: String? = null
                rows.drop(1).forEach { line ->
                    val indent = line.indexOfFirst { !it.isWhitespace() }
                    if (indent == parentIndent + 2) {
                        val match = Regex("^([a-z0-9_]+):(.*)$").matchEntire(line.trim())
                        if (match != null) {
                            activeKey = match.groupValues[1]
                            entries.getOrPut(requireNotNull(activeKey)) { mutableListOf() }
                            match.groupValues[2].trim().takeIf(String::isNotEmpty)?.let { value ->
                                entries.getValue(requireNotNull(activeKey)).add(unquote(value))
                            }
                        }
                    } else if (indent == parentIndent + 4 && line.trim().startsWith("- ")) {
                        entries.getValue(requireNotNull(activeKey)).add(unquote(line.trim().removePrefix("- ")))
                    }
                }
                requireThat(entries.values.none { it.isEmpty() }) { "canonical profile contains a non-scalar/non-list value" }
                return entries.mapValues { it.value.toList() }
            }
            fun useCase(rows: List<String>): CanonicalUseCase {
                val allowedStart = rows.indexOfFirst { it.trim() == "allowed_attributes:" }
                requireThat(allowedStart >= 0)
                val allowedIndent = rows[allowedStart].indexOfFirst { !it.isWhitespace() }
                val allowed = rows.drop(allowedStart + 1).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { !it.isWhitespace() } > allowedIndent
                }.mapNotNull { line -> line.trim().takeIf { it.startsWith("- ") }?.removePrefix("- ") }
                return CanonicalUseCase(
                    scalar(rows, "rp_id"),
                    scalar(rows, "service_id"),
                    scalar(rows, "service_instance_id"),
                    scalar(rows, "channel"),
                    scalar(rows, "intended_use"),
                    scalar(rows, "policy_version"),
                    allowed,
                )
            }

            val useCaseStarts = lines.indices.filter { lines[it].startsWith("    - use_case_id:") }
            requireThat(useCaseStarts.size == 2) { "canonical RP use-case count changed" }
            val online = useCase(block(useCaseStarts[0], 4))
            val proximity = useCase(block(useCaseStarts[1], 4))
            val onlineKeyId = lines.dropWhile { it.trim() != "channel_key_bindings:" }
                .dropWhile { it.trim() != "${online.channel}:" }
                .first { it.trim().startsWith("leaf_key_id:") }.substringAfter(':').let(::unquote)
            val attributesDigestDomain = lines.dropWhile { it.trim() != "allowed_attributes_digest_input:" }
                .first { it.trim().startsWith("domain:") }.substringAfter(':').let(::unquote)
            val rootLifetime = lines.mapNotNull { line ->
                Regex("root_not_after: .*PLUS_([0-9]+)_DAYS_MAXIMUM_([0-9]+)_DAYS").find(line)?.let { match ->
                    match.groupValues[1].toLong() to match.groupValues[2].toLong()
                }
            }.distinct().single()
            val directCertificateProfile = namedSection("direct_p256_certificate_profile")
            val rpAccessCertificate = namedSection("rp_access_certificate")
            val directValues = immediateValues(directCertificateProfile)
            val rpValues = immediateValues(rpAccessCertificate)
            fun one(values: Map<String, List<String>>, key: String): String = values.getValue(key).single()
            return CanonicalProfile(
                profileId = topLevel("profile_id"),
                accessCaProfile = one(rpValues, "profile"),
                readerAuthEkuOid = one(rpValues, "extended_key_usage_oid"),
                caKeyId = distinctScalar("issuer_key_id"),
                onlineKeyId = onlineKeyId,
                attributesDigestDomain = attributesDigestDomain,
                maximumLeafValidityDays = one(rpValues, "validity_days").toLong(),
                crlPublishMinutes = one(rpValues, "status_publish_max_interval_minutes").toLong(),
                crlNextUpdateMinutes = one(rpValues, "status_next_update_max_minutes").toLong(),
                rootTailDays = rootLifetime.first,
                maximumRootDays = one(directValues, "root_maximum_validity_days").toLong(),
                crlDistributionPointTemplate = distinctScalar("crl_distribution_point_template"),
                leafBasicConstraints = one(directValues, "leaf_basic_constraints"),
                certificateSerial = one(directValues, "certificate_serial"),
                rpValiditySemantics = one(rpValues, "validity_semantics"),
                directCertificateProfileValues = directValues,
                rpAccessCertificateValues = rpValues,
                online = online,
                proximity = proximity,
            )
        }
    }
}

private class MutableClock(var now: Instant = NOW) : () -> Instant {
    override fun invoke(): Instant = now
}

private class FixtureCaBroker(
    private val pair: KeyPair = p256(),
    private val failOnSignCall: Int? = null,
) : CaKeyBroker {
    private var signCalls = 0
    override val keyVersionId: String = "${CANON.caKeyId}.${independentSha256(pair.public.encoded)}"
    override fun publicKeySpki(): ByteArray = pair.public.encoded.clone()
    override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray {
        signCalls += 1
        if (signCalls == failOnSignCall) throw IllegalStateException("injected signer failure at call $signCalls")
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(tbsDer)
            sign()
        }
    }

    fun signer(algorithm: String = "SHA256withECDSA"): ContentSigner = JcaContentSignerBuilder(algorithm).build(pair.private)
}

private data class Harness(
    val clock: MutableClock,
    val ca: SyntheticRpAccessCa,
    val validator: RpAccessValidator,
    val onlineKey: OnlineLeafKeyBinding,
    val readerKey: ReaderAuthLeafKeyBinding,
    val fixtureBroker: FixtureCaBroker?,
)

private fun fixtureHarness(runId: String = RUN_ID): Harness {
    val clock = MutableClock()
    val broker = FixtureCaBroker()
    val ca = SyntheticRpAccessCa(horizon(runId), broker, clock)
    val onlinePair = p256()
    val readerPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(onlinePair.public.encoded)}", onlinePair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:age-check-01", readerPair.public.encoded)
    return Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, broker)
}

private fun typedBrokerHarness(): Harness {
    val clock = MutableClock()
    val catalogue = KeyCatalogue.load(Path.of("../../infra/key-management/catalogue.json"))
    val broker = TypedKeyBroker(RUN_ID, catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val caBinding = OpsKeysCaKeyBroker(
        broker,
        workloadSvid(issuer, catalogue, CA_KEY_ID),
    )
    val online = OpsKeysOnlineLeafKey(
        broker,
        workloadSvid(issuer, catalogue, ONLINE_KEY_ID),
    ).binding()
    val readerPair = p256()
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:age-check-01", readerPair.public.encoded)
    val ca = SyntheticRpAccessCa(horizon(), caBinding, clock)
    return Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, null)
}

private fun workloadSvid(issuer: WorkloadSvidIssuer, catalogue: KeyCatalogue, keyId: String): WorkloadSvid {
    val definition = requireNotNull(catalogue.static(keyId))
    val repositoryRoot = Path.of(requireNotNull(System.getProperty("bgow.repository.root")))
    val canonicalLines = Files.readAllLines(repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
    val transparencyStart = canonicalLines.indexOfFirst { it.trim() == "transparency_log_authorization_boundary:" }
    requireThat(transparencyStart >= 0)
    val canonicalIdentity = canonicalLines.drop(transparencyStart + 1)
        .first { it.trim().startsWith("workload_identity:") }
        .substringAfter(':').trim().removeSurrounding("\"")
    val trustPrefix = canonicalIdentity.substringBefore("transparency/log")
    return issuer.issue("$trustPrefix${definition.serviceOwner.lowercase()}")
}

private fun maximumLeafHorizonHarness(): Harness {
    val clock = MutableClock(NOW)
    val broker = FixtureCaBroker()
    val maximumHorizon = RunHorizon(CANON.profileId, RUN_ID, NOW, NOW.plus(Duration.ofDays(30)))
    val ca = SyntheticRpAccessCa(maximumHorizon, broker, clock)
    val onlinePair = p256()
    val readerPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(onlinePair.public.encoded)}", onlinePair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:age-check-maximum-horizon", readerPair.public.encoded)
    return Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, broker)
}

private fun horizon(runId: String = RUN_ID): RunHorizon = RunHorizon(CANON.profileId, runId, RUN_START, TEARDOWN)

private fun binding(
    useCase: CanonicalUseCase = CANON.online,
    intendedUse: String = useCase.intendedUse,
): RpBinding = RpBinding(
    rpId = useCase.rpId,
    serviceId = useCase.serviceId,
    serviceInstanceId = useCase.serviceInstanceId,
    intendedUse = intendedUse,
    policyVersion = useCase.policyVersion,
    allowedAttributesSha256 = useCase.allowedAttributesSha256,
)

private fun request(
    harness: Harness,
    requestId: String = "request-0001",
    profileId: String = CANON.profileId,
    runId: String = RUN_ID,
    rpBinding: RpBinding = binding(),
    purpose: AccessPurpose = AccessPurpose.ONLINE_OPENID4VP,
    keyBinding: LeafKeyBinding = harness.onlineKey,
    notBefore: Instant = NOW,
    requestedNotAfter: Instant = TEARDOWN,
): IssueRequest = IssueRequest(
    requestId,
    profileId,
    runId,
    rpBinding,
    purpose,
    keyBinding,
    notBefore,
    requestedNotAfter,
)

private fun validate(
    harness: Harness,
    issued: IssuedAccessCertificate,
    crl: CrlArtifact = harness.ca.publishedCrl(),
    expectedBinding: RpBinding = issued.reference.binding,
    expectedPurpose: AccessPurpose = issued.reference.purpose,
    expectedLeafKeyId: String = when (issued.reference.purpose) {
        AccessPurpose.ONLINE_OPENID4VP -> harness.onlineKey.keyVersionId
        AccessPurpose.PROXIMITY_READER_AUTH -> harness.readerKey.keyId
    },
    expectedKey: ByteArray = when (issued.reference.purpose) {
        AccessPurpose.ONLINE_OPENID4VP -> harness.onlineKey.publicKeySpki
        AccessPurpose.PROXIMITY_READER_AUTH -> harness.readerKey.publicKeySpki
    },
    now: Instant = harness.clock.now,
): ValidationResult = harness.validator.validate(
    issued.der(),
    harness.ca.rootCertificate.der(),
    crl.der(),
    issued.reference,
    CANON.profileId,
    RUN_ID,
    expectedBinding,
    expectedPurpose,
    expectedLeafKeyId,
    expectedKey,
    now,
)

private fun requireThat(condition: Boolean, message: () -> String = { "assertion failed" }) {
    if (!condition) throw AssertionError(message())
}

private fun requireValid(result: ValidationResult) {
    requireThat(result.valid) { "expected valid, got ${result.finding}" }
}

private fun requireInvalid(result: ValidationResult) {
    requireThat(!result.valid) { "expected parser-backed refusal, got $result" }
}

private fun requireTypedInvalid(result: ValidationResult) {
    requireThat(!result.valid && result.finding != null) { "expected typed invalid ValidationResult, got $result" }
}

private fun requireFinding(result: ValidationResult, expectedFindingName: String) {
    requireThat(!result.valid && result.finding?.name == expectedFindingName) {
        "expected $expectedFindingName, got $result"
    }
}

private inline fun requireRefused(block: () -> Unit) {
    try {
        block()
        throw AssertionError("expected request refusal")
    } catch (_: RequestRefused) {
        // The exception boundary is observable; an implementation-owned reason enum is not the oracle.
    }
}

private data class ValidationInput(
    val leafDer: ByteArray,
    val rootDer: ByteArray,
    val crlDer: ByteArray,
    val reference: AccessCertificateReference,
    val expectedBinding: RpBinding,
    val expectedPurpose: AccessPurpose,
    val expectedLeafKeyId: String,
    val expectedKey: ByteArray,
    val now: Instant = NOW,
)

private fun validateInput(
    expectedRoot: ByteArray,
    input: ValidationInput,
    enforcement: ValidationEnforcement = ValidationEnforcement(),
): ValidationResult = RpAccessValidator(expectedRoot).validateWithEnforcement(
    input.leafDer,
    input.rootDer,
    input.crlDer,
    input.reference,
    CANON.profileId,
    RUN_ID,
    input.expectedBinding,
    input.expectedPurpose,
    input.expectedLeafKeyId,
    input.expectedKey,
    input.now,
    enforcement,
)

/** Four-step proof: control pass, one-property refusal, sole-enforcement bypass pass, restored refusal. */
private fun fourStep(
    expectedRoot: ByteArray,
    valid: ValidationInput,
    violated: ValidationInput,
    disabled: ValidationEnforcement,
    enforced: ValidationEnforcement = ValidationEnforcement(),
    parserObservesViolation: (ValidationInput) -> Boolean,
) {
    requireValid(validateInput(expectedRoot, valid, enforced))
    requireThat(parserObservesViolation(violated)) { "real DER parser did not observe the named violation" }
    requireInvalid(validateInput(expectedRoot, violated, enforced))
    requireValid(validateInput(expectedRoot, violated, disabled))
    requireInvalid(validateInput(expectedRoot, violated, enforced))
}

private data class LeafVariant(
    val keyPair: KeyPair = p256(),
    val signatureAlgorithm: String = "SHA256withECDSA",
    val notBefore: Instant = NOW,
    val notAfter: Instant = NOW.plus(Duration.ofDays(1)),
    val commonName: String = "$RUN_ID:${binding().rpId}",
    val serial: BigInteger = positive128BitSerial(),
    val basicConstraints: FixtureBasicConstraints = FixtureBasicConstraints.CA_FALSE,
    val basicConstraintsCritical: Boolean = true,
    val keyUsage: Int? = KeyUsage.digitalSignature,
    val ekuOid: String? = CANON.readerAuthEkuOid,
    val includeAki: Boolean = true,
    val includeSki: Boolean = true,
    val includeDistributionPoint: Boolean = true,
    val accessProfile: String = CANON.accessCaProfile,
    val profileId: String = CANON.profileId,
    val runId: String = RUN_ID,
    val rpBinding: RpBinding = binding(),
    val channel: String = CANON.online.channel,
    val leafKeyId: String = "${CANON.onlineKeyId}.${independentSha256(keyPair.public.encoded)}",
    val malformedExtensions: Set<String> = emptySet(),
    val malformedBinding: Boolean = false,
)

private enum class FixtureBasicConstraints {
    CA_FALSE,
    CA_TRUE,
    ABSENT,
}

private fun positive128BitSerial(): BigInteger {
    var serial: BigInteger
    do {
        serial = BigInteger(1, SecureRandom().generateSeed(16))
    } while (serial == BigInteger.ZERO)
    return serial
}

private fun forgedLeaf(harness: Harness, variant: LeafVariant): IssuedAccessCertificate {
    val broker = requireNotNull(harness.fixtureBroker)
    val root = certificate(harness.ca.rootCertificate.der())
    val rootName = X500Name.getInstance(root.subjectX500Principal.encoded)
    val spki = SubjectPublicKeyInfo.getInstance(variant.keyPair.public.encoded)
    val builder = X509v3CertificateBuilder(
        rootName,
        variant.serial,
        Date.from(variant.notBefore),
        Date.from(variant.notAfter),
        X500Name("CN=${variant.commonName}"),
        spki,
    )
    val utils = JcaX509ExtensionUtils()
    if (Extension.basicConstraints.id in variant.malformedExtensions) {
        builder.addExtension(
            Extension.basicConstraints,
            false,
            DERUTF8String("malformed-basic-constraints"),
        )
    } else {
        when (variant.basicConstraints) {
            FixtureBasicConstraints.CA_FALSE -> builder.addExtension(
                Extension.basicConstraints,
                variant.basicConstraintsCritical,
                BasicConstraints(false),
            )
            FixtureBasicConstraints.CA_TRUE -> builder.addExtension(
                Extension.basicConstraints,
                variant.basicConstraintsCritical,
                BasicConstraints(true),
            )
            FixtureBasicConstraints.ABSENT -> Unit
        }
    }
    if (Extension.keyUsage.id in variant.malformedExtensions) {
        builder.addExtension(Extension.keyUsage, false, DERUTF8String("malformed-key-usage"))
    } else {
        variant.keyUsage?.let { builder.addExtension(Extension.keyUsage, true, KeyUsage(it)) }
    }
    if (Extension.extendedKeyUsage.id in variant.malformedExtensions) {
        builder.addExtension(Extension.extendedKeyUsage, false, DERUTF8String("malformed-extended-key-usage"))
    } else variant.ekuOid?.let { oid ->
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.getInstance(org.bouncycastle.asn1.ASN1ObjectIdentifier(oid))),
        )
    }
    if (Extension.authorityKeyIdentifier.id in variant.malformedExtensions) {
        builder.addExtension(Extension.authorityKeyIdentifier, false, DERUTF8String("malformed-aki"))
    } else if (variant.includeAki) {
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(rootSki(root)))
    }
    if (Extension.subjectKeyIdentifier.id in variant.malformedExtensions) {
        builder.addExtension(Extension.subjectKeyIdentifier, false, DERUTF8String("malformed-ski"))
    } else if (variant.includeSki) {
        builder.addExtension(Extension.subjectKeyIdentifier, false, utils.createSubjectKeyIdentifier(spki))
    }
    if (Extension.cRLDistributionPoints.id in variant.malformedExtensions) {
        builder.addExtension(Extension.cRLDistributionPoints, false, DERUTF8String("malformed-crl-distribution-point"))
    } else if (variant.includeDistributionPoint) {
        val names = GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, canonicalCrlDistributionPoint(variant.runId)))
        val point = org.bouncycastle.asn1.x509.DistributionPoint(
            org.bouncycastle.asn1.x509.DistributionPointName(org.bouncycastle.asn1.x509.DistributionPointName.FULL_NAME, names),
            null,
            null,
        )
        builder.addExtension(Extension.cRLDistributionPoints, false, org.bouncycastle.asn1.x509.CRLDistPoint(arrayOf(point)))
    }
    val template = harness.ca.issue(
        request(harness, requestId = "binding-extension-template", runId = harness.ca.horizon.runId),
    )
    builder.addExtension(
        ASN1ObjectIdentifier(bindingExtensionOid(certificate(template.der()))),
        true,
        if (variant.malformedBinding) {
            DERUTF8String("malformed-leaf-binding")
        } else {
            DERSequence(
                listOf(
                    variant.accessProfile,
                    variant.profileId,
                    variant.runId,
                    variant.channel,
                    variant.leafKeyId,
                    variant.rpBinding.rpId,
                    variant.rpBinding.serviceId,
                    variant.rpBinding.serviceInstanceId,
                    variant.rpBinding.intendedUse,
                    variant.rpBinding.policyVersion,
                    variant.rpBinding.allowedAttributesSha256,
                ).map(::DERUTF8String).toTypedArray(),
            )
        },
    )
    val der = builder.build(broker.signer(variant.signatureAlgorithm)).encoded
    val purpose = if (variant.channel == CANON.online.channel) AccessPurpose.ONLINE_OPENID4VP else AccessPurpose.PROXIMITY_READER_AUTH
    return issuedReference(der, variant.commonName, variant.notBefore, variant.notAfter, variant.rpBinding, purpose, variant.leafKeyId)
}

private fun issuedReference(
    der: ByteArray,
    commonName: String,
    notBefore: Instant,
    notAfter: Instant,
    rpBinding: RpBinding,
    purpose: AccessPurpose,
    leafKeyId: String,
): IssuedAccessCertificate {
    val parsed = certificate(der)
    val reference = AccessCertificateReference(
        CANON.profileId,
        RUN_ID,
        independentSha256(der),
        independentSha256(parsed.publicKey.encoded),
        leafKeyId,
        CANON.caKeyId,
        parsed.serialNumber.toString(16),
        commonName,
        notBefore,
        notAfter,
        canonicalCrlDistributionPoint(RUN_ID),
        purpose,
        rpBinding,
    )
    return IssuedAccessCertificate(der, reference)
}

private fun forgedCrl(
    harness: Harness,
    number: BigInteger? = BigInteger.ONE,
    thisUpdate: Instant = NOW,
    nextUpdate: Instant = NOW.plus(Duration.ofHours(24)),
    revokedSerial: BigInteger? = null,
    wrongSigner: Boolean = false,
    signatureAlgorithm: String = "SHA256withECDSA",
    includeAki: Boolean = true,
    mismatchedAki: Boolean = false,
    criticalExtensionOid: String? = null,
    criticalEntryExtensionOid: String? = null,
): ByteArray {
    val root = certificate(harness.ca.rootCertificate.der())
    val builder = X509v2CRLBuilder(X500Name.getInstance(root.subjectX500Principal.encoded), Date.from(thisUpdate))
    builder.setNextUpdate(Date.from(nextUpdate))
    revokedSerial?.let { serial ->
        if (criticalEntryExtensionOid != null) {
            val entryExtensions = ExtensionsGenerator()
            entryExtensions.addExtension(ASN1ObjectIdentifier(criticalEntryExtensionOid), true, DERUTF8String("critical-entry"))
            builder.addCRLEntry(serial, Date.from(thisUpdate), entryExtensions.generate())
        } else {
            builder.addCRLEntry(serial, Date.from(thisUpdate), 0)
        }
    }
    if (includeAki) {
        val akiKeyId = if (mismatchedAki) {
            JcaX509ExtensionUtils().createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(p256().public.encoded)).keyIdentifier
        } else {
            rootSki(root)
        }
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(akiKeyId))
    }
    number?.let { builder.addExtension(Extension.cRLNumber, false, ASN1Integer(it)) }
    criticalExtensionOid?.let { oid ->
        builder.addExtension(ASN1ObjectIdentifier(oid), true, DERUTF8String("critical-crl-extension"))
    }
    val signer = if (wrongSigner) {
        JcaContentSignerBuilder(signatureAlgorithm).build(p256().private)
    } else {
        requireNotNull(harness.fixtureBroker).signer(signatureAlgorithm)
    }
    return builder.build(signer).encoded
}

private fun selfSignedRootWithoutBinding(harness: Harness): ByteArray {
    val broker = requireNotNull(harness.fixtureBroker)
    val template = certificate(harness.ca.rootCertificate.der())
    val name = X500Name.getInstance(template.subjectX500Principal.encoded)
    val spki = SubjectPublicKeyInfo.getInstance(template.publicKey.encoded)
    val builder = X509v3CertificateBuilder(
        name,
        BigInteger(1, SecureRandom().generateSeed(16)),
        template.notBefore,
        template.notAfter,
        name,
        spki,
    )
    val ski = JcaX509ExtensionUtils().createSubjectKeyIdentifier(spki)
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
    builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    builder.addExtension(Extension.subjectKeyIdentifier, false, ski)
    builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(ski.keyIdentifier))
    return builder.build(broker.signer()).encoded.also { der ->
        certificate(der).verify(template.publicKey)
    }
}

private fun forgedRoot(
    harness: Harness,
    notBefore: Instant,
    notAfter: Instant,
    bindingRunStart: Instant,
    bindingTeardown: Instant,
    malformedBinding: Boolean = false,
): ByteArray {
    val broker = requireNotNull(harness.fixtureBroker)
    val template = certificate(harness.ca.rootCertificate.der())
    val name = X500Name.getInstance(template.subjectX500Principal.encoded)
    val spki = SubjectPublicKeyInfo.getInstance(template.publicKey.encoded)
    val builder = X509v3CertificateBuilder(
        name,
        positive128BitSerial(),
        Date.from(notBefore),
        Date.from(notAfter),
        name,
        spki,
    )
    val ski = JcaX509ExtensionUtils().createSubjectKeyIdentifier(spki)
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
    builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    builder.addExtension(Extension.subjectKeyIdentifier, false, ski)
    builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(ski.keyIdentifier))
    builder.addExtension(
        ASN1ObjectIdentifier(bindingExtensionOid(template)),
        true,
        if (malformedBinding) {
            DERUTF8String("malformed-root-binding")
        } else {
            DERSequence(
                listOf(
                    CANON.accessCaProfile,
                    CANON.profileId,
                    RUN_ID,
                    bindingRunStart.toString(),
                    bindingTeardown.toString(),
                ).map(::DERUTF8String).toTypedArray(),
            )
        },
    )
    return builder.build(broker.signer()).encoded
}

private fun input(
    harness: Harness,
    issued: IssuedAccessCertificate,
    crlDer: ByteArray = harness.ca.publishedCrl().der(),
    rootDer: ByteArray = harness.ca.rootCertificate.der(),
    expectedBinding: RpBinding = binding(),
    expectedPurpose: AccessPurpose = AccessPurpose.ONLINE_OPENID4VP,
    expectedLeafKeyId: String = issued.reference.leafKeyId,
    expectedKey: ByteArray = certificate(issued.der()).publicKey.encoded,
    now: Instant = NOW,
): ValidationInput = ValidationInput(
    issued.der(),
    rootDer,
    crlDer,
    issued.reference,
    expectedBinding,
    expectedPurpose,
    expectedLeafKeyId,
    expectedKey,
    now,
)

private fun testTypedBrokerIssuanceUsesRfc5280StructuresAndDistinctBindings() {
    val harness = typedBrokerHarness()
    val online = harness.ca.issue(request(harness))
    val readerBinding = binding(CANON.proximity)
    val reader = harness.ca.issue(
        request(
            harness,
            requestId = "request-reader-0001",
            rpBinding = readerBinding,
            purpose = AccessPurpose.PROXIMITY_READER_AUTH,
            keyBinding = harness.readerKey,
        ),
    )
    val onlineCertificate = certificate(online.der())
    val readerCertificate = certificate(reader.der())
    val rootCertificate = certificate(harness.ca.rootCertificate.der())
    requireValid(validate(harness, online))
    requireValid(validate(harness, reader, expectedBinding = readerBinding))
    requireThat(!onlineCertificate.publicKey.encoded.contentEquals(readerCertificate.publicKey.encoded))
    requireThat(online.reference.leafKeyId.startsWith("${CANON.onlineKeyId}."))
    requireThat(reader.reference.leafKeyId.startsWith("reader-device-local:"))
    requireThat(CANON.directCertificateProfileValues.getValue("leaf_curve") == listOf("P_256"))
    requireThat((onlineCertificate.publicKey as java.security.interfaces.ECPublicKey).params.curve.field.fieldSize == 256)
    requireThat(CANON.rpAccessCertificateValues.getValue("signature_algorithm") == listOf("ES256"))
    requireThat(CANON.rpAccessCertificateValues.getValue("certificate_signature_hash") == listOf("SHA256"))
    requireThat(onlineCertificate.sigAlgOID == "1.2.840.10045.4.3.2")
    requireThat(onlineCertificate.getExtensionValue(Extension.basicConstraints.id) != null && onlineCertificate.basicConstraints == -1)
    requireThat(onlineCertificate.keyUsage?.let { usage -> usage[0] && usage.indices.drop(1).none { usage[it] } } == true)
    requireThat(Extension.keyUsage.id in onlineCertificate.criticalExtensionOIDs.orEmpty())
    requireThat(onlineCertificate.extendedKeyUsage == listOf(CANON.readerAuthEkuOid))
    requireThat(akiBytes(onlineCertificate).contentEquals(rootSki(rootCertificate)))
    requireThat(skiBytes(onlineCertificate).contentEquals(JcaX509ExtensionUtils().createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(onlineCertificate.publicKey.encoded)).keyIdentifier))
    requireThat(onlineCertificate.serialNumber.signum() > 0 && onlineCertificate.serialNumber.bitLength() <= 128)
    onlineCertificate.verify(rootCertificate.publicKey)
    val onlineBinding = parsedLeafBinding(onlineCertificate)
    val readerCertificateBinding = parsedLeafBinding(readerCertificate)
    requireThat(onlineBinding.accessProfile == CANON.accessCaProfile)
    requireThat(onlineBinding.leafKeyId == harness.onlineKey.keyVersionId)
    requireThat(online.reference.leafKeyId == harness.onlineKey.keyVersionId)
    requireThat(onlineBinding.profileId == CANON.profileId)
    requireThat(onlineBinding.channel == CANON.online.channel)
    requireThat(onlineBinding.binding == binding(CANON.online))
    requireThat(parsedCommonName(onlineCertificate) == "$RUN_ID:${CANON.online.rpId}")
    requireThat(readerCertificateBinding.channel == CANON.proximity.channel)
    requireThat(readerCertificateBinding.binding == readerBinding)
    requireThat(readerCertificateBinding.leafKeyId == harness.readerKey.keyId)
    val wrongCurvePair = ec("secp384r1")
    try {
        OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(wrongCurvePair.public.encoded)}", wrongCurvePair.public.encoded)
        throw AssertionError("non-P-256 online key crossed the leaf-key boundary")
    } catch (_: IllegalArgumentException) {
        // Production LeafKeyBinding construction owns the curve, before issuance.
    }
    proveApiByteArraysAreDefensivelyCopied()
    proveSubSecondInstantTruncationAndSameSecondRejection()
    println("PROOF typed broker returned key version ${harness.onlineKey.keyVersionId} is the exact accepted online leaf binding")
}

private fun proveSubSecondInstantTruncationAndSameSecondRejection() {
    val subRunStart = Instant.parse("2026-08-12T12:00:00.123456789Z")
    val subTeardown = Instant.parse("2026-08-14T12:00:00.987654321Z")
    val subNow = Instant.parse("2026-08-12T13:00:00.456789123Z")
    val clock = MutableClock(subNow)
    val broker = FixtureCaBroker()
    val ca = SyntheticRpAccessCa(RunHorizon(CANON.profileId, RUN_ID, subRunStart, subTeardown), broker, clock)
    val onlinePair = p256()
    val readerPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(onlinePair.public.encoded)}", onlinePair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:subsecond-01", readerPair.public.encoded)
    val harness = Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, broker)

    val issued = ca.issue(
        request(
            harness,
            requestId = "request-subsecond-valid",
            notBefore = subNow,
            requestedNotAfter = subTeardown,
        ),
    )
    val parsedLeaf = certificate(issued.der())
    requireThat(issued.reference.notBefore == parsedLeaf.notBefore.toInstant())
    requireThat(issued.reference.notAfter == parsedLeaf.notAfter.toInstant())
    val crlArtifact = ca.publishedCrl()
    val parsedCrl = crl(crlArtifact.der())
    requireThat(crlArtifact.thisUpdate == parsedCrl.thisUpdate.toInstant())
    requireThat(crlArtifact.nextUpdate == parsedCrl.nextUpdate.toInstant())
    requireValid(validate(harness, issued, crlArtifact, now = subNow))

    // Same-second notBefore/notAfter must be rejected after whole-second truncation.
    val sameSecondStart = Instant.parse("2026-08-12T13:00:00.100000000Z")
    val sameSecondEnd = Instant.parse("2026-08-12T13:00:00.900000000Z")
    val refusedSameSecond = runCatching {
        ca.issue(
            request(
                harness,
                requestId = "request-same-second",
                notBefore = sameSecondStart,
                requestedNotAfter = sameSecondEnd,
            ),
        )
    }.exceptionOrNull()
    requireThat(refusedSameSecond is RequestRefused && refusedSameSecond.reason == Refusal.OUTSIDE_RUN_HORIZON) {
        "expected OUTSIDE_RUN_HORIZON for same-second notBefore/notAfter, got $refusedSameSecond"
    }
}

private fun proveApiByteArraysAreDefensivelyCopied() {
    val catalogue = KeyCatalogue.load(Path.of("../../infra/key-management/catalogue.json"))
    val typedBroker = TypedKeyBroker(RUN_ID, catalogue)
    val issuer = typedBroker.provisionStaticCatalogue()
    val caBroker = OpsKeysCaKeyBroker(
        typedBroker,
        workloadSvid(issuer, catalogue, CA_KEY_ID),
    )
    val caSpki = caBroker.publicKeySpki()
    val caSpkiSnapshot = caSpki.clone()
    caSpki.fill(0)
    requireThat(caBroker.publicKeySpki().contentEquals(caSpkiSnapshot))
    val tbs = "defensive-copy-proof".toByteArray(Charsets.US_ASCII)
    val tbsSnapshot = tbs.clone()
    val signature = caBroker.signCertificateOrCrl(tbs)
    requireThat(tbs.contentEquals(tbsSnapshot))
    tbs.fill(0)
    requireThat(Signature.getInstance("SHA256withECDSA").run {
        initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(caSpkiSnapshot)))
        update(tbsSnapshot)
        verify(signature)
    })
    signature.fill(0)
    val replacementSignature = caBroker.signCertificateOrCrl(tbsSnapshot)
    requireThat(Signature.getInstance("SHA256withECDSA").run {
        initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(caSpkiSnapshot)))
        update(tbsSnapshot)
        verify(replacementSignature)
    })

    val onlineHarness = typedBrokerHarness()
    val brokerIssuedSpki = onlineHarness.onlineKey.publicKeySpki
    val substitutedSpki = p256().public.encoded
    val escapedSpki = onlineHarness.onlineKey.publicKeySpki
    substitutedSpki.copyInto(escapedSpki)
    val issuedAfterSubstitution = onlineHarness.ca.issue(
        request(onlineHarness, requestId = "request-mutated-broker-binding"),
    )
    requireThat(certificate(issuedAfterSubstitution.der()).publicKey.encoded.contentEquals(brokerIssuedSpki))
    requireThat(!certificate(issuedAfterSubstitution.der()).publicKey.encoded.contentEquals(substitutedSpki))
    requireValid(validate(onlineHarness, issuedAfterSubstitution, expectedKey = brokerIssuedSpki))
    requireInvalid(validate(onlineHarness, issuedAfterSubstitution, expectedKey = substitutedSpki))

    val onlineConstructorInput = p256().public.encoded
    val onlineConstructorSnapshot = onlineConstructorInput.clone()
    val onlineBinding = OnlineLeafKeyBinding(
        "${CANON.onlineKeyId}.${independentSha256(onlineConstructorInput)}",
        onlineConstructorInput,
    )
    onlineConstructorInput.fill(0)
    requireThat(onlineBinding.publicKeySpki.contentEquals(onlineConstructorSnapshot))
    val onlineReturn = onlineBinding.publicKeySpki
    onlineReturn.fill(0)
    requireThat(onlineBinding.publicKeySpki.contentEquals(onlineConstructorSnapshot))

    val readerConstructorInput = p256().public.encoded
    val readerConstructorSnapshot = readerConstructorInput.clone()
    val readerBinding = ReaderAuthLeafKeyBinding("reader-device-local:defensive-copy", readerConstructorInput)
    readerConstructorInput.fill(0)
    requireThat(readerBinding.publicKeySpki.contentEquals(readerConstructorSnapshot))
    val readerReturn = readerBinding.publicKeySpki
    readerReturn.fill(0)
    requireThat(readerBinding.publicKeySpki.contentEquals(readerConstructorSnapshot))

    val issuedDerInput = issuedAfterSubstitution.der()
    val issuedDerSnapshot = issuedDerInput.clone()
    val issuedArtifact = IssuedAccessCertificate(issuedDerInput, issuedAfterSubstitution.reference)
    issuedDerInput.fill(0)
    requireThat(issuedArtifact.der().contentEquals(issuedDerSnapshot))
    issuedArtifact.der().fill(0)
    requireThat(issuedArtifact.der().contentEquals(issuedDerSnapshot))

    val crl = onlineHarness.ca.publishedCrl()
    val crlDerInput = crl.der()
    val crlDerSnapshot = crlDerInput.clone()
    val crlArtifact = CrlArtifact(
        crlDerInput,
        crl.artefactId,
        crl.profileId,
        crl.runId,
        crl.number,
        crl.thisUpdate,
        crl.nextUpdate,
        crl.publishedAt,
    )
    crlDerInput.fill(0)
    requireThat(crlArtifact.der().contentEquals(crlDerSnapshot))
    crlArtifact.der().fill(0)
    requireThat(crlArtifact.der().contentEquals(crlDerSnapshot))

    val root = onlineHarness.ca.rootCertificate
    val rootDerInput = root.der()
    val rootDerSnapshot = rootDerInput.clone()
    val rootArtifact = IssuedRootCertificate(
        rootDerInput,
        root.artefactId,
        root.profileId,
        root.runId,
        root.keyVersionId,
    )
    rootDerInput.fill(0)
    requireThat(rootArtifact.der().contentEquals(rootDerSnapshot))
    rootArtifact.der().fill(0)
    requireThat(rootArtifact.der().contentEquals(rootDerSnapshot))

    val publishedCrlReturn = onlineHarness.ca.publishedCrl()
    publishedCrlReturn.der().fill(0)
    requireThat(onlineHarness.ca.publishedCrl().der().contentEquals(crlDerSnapshot))

    val validatorRootInput = rootDerSnapshot.clone()
    val pinnedValidator = RpAccessValidator(validatorRootInput)
    val foreignRun = "run-999999999999999999999999"
    val foreign = generateSequence { fixtureHarness(foreignRun) }
        .take(128)
        .first { it.ca.rootCertificate.der().size == validatorRootInput.size }
    val foreignRoot = foreign.ca.rootCertificate.der()
    val foreignIssued = foreign.ca.issue(request(foreign, runId = foreignRun, requestId = "request-foreign-root-copy"))
    requireValid(
        foreign.validator.validate(
            foreignIssued.der(),
            foreignRoot,
            foreign.ca.publishedCrl().der(),
            foreignIssued.reference,
            CANON.profileId,
            foreignRun,
            binding(),
            AccessPurpose.ONLINE_OPENID4VP,
            foreign.onlineKey.keyVersionId,
            foreign.onlineKey.publicKeySpki,
            NOW,
        ),
    )
    foreignRoot.copyInto(validatorRootInput)
    requireFinding(
        pinnedValidator.validate(
            foreignIssued.der(),
            foreignRoot,
            foreign.ca.publishedCrl().der(),
            foreignIssued.reference,
            CANON.profileId,
            foreignRun,
            binding(),
            AccessPurpose.ONLINE_OPENID4VP,
            foreign.onlineKey.keyVersionId,
            foreign.onlineKey.publicKeySpki,
            NOW,
        ),
        "WRONG_ROOT",
    )

    val validatorLeafArgument = issuedAfterSubstitution.der()
    val validatorRootArgument = rootDerSnapshot.clone()
    val validatorCrlArgument = crlDerSnapshot.clone()
    val validatorKeyArgument = brokerIssuedSpki.clone()
    requireValid(
        pinnedValidator.validate(
            validatorLeafArgument,
            validatorRootArgument,
            validatorCrlArgument,
            issuedAfterSubstitution.reference,
            CANON.profileId,
            RUN_ID,
            binding(),
            AccessPurpose.ONLINE_OPENID4VP,
            onlineHarness.onlineKey.keyVersionId,
            validatorKeyArgument,
            NOW,
        ),
    )
    validatorLeafArgument.fill(0)
    validatorRootArgument.fill(0)
    validatorCrlArgument.fill(0)
    validatorKeyArgument.fill(0)
    requireValid(validate(onlineHarness, issuedAfterSubstitution, expectedKey = brokerIssuedSpki))
    println("PROOF every API ByteArray constructor input, property/method return and validator argument is isolated by a defensive copy")
    println("PROOF substituted broker binding SPKI was not issued or validated; overwritten validator root input did not replace its pin")
}

private fun testLeafProfilePropertiesHaveIndependentFourStepRefusals() {
    val harness = fixtureHarness()
    val validLeaf = forgedLeaf(harness, LeafVariant())
    val valid = input(harness, validLeaf)
    val root = harness.ca.rootCertificate.der()
    val validParsed = certificate(validLeaf.der())
    data class Case(val leaf: IssuedAccessCertificate, val disabled: ValidationEnforcement, val parserViolation: (ValidationInput) -> Boolean)
    val cases = listOf(
        Case(forgedLeaf(harness, LeafVariant(keyPair = ec("secp384r1"))), ValidationEnforcement(leafCurve = false)) {
            val validCurve = (validParsed.publicKey as java.security.interfaces.ECPublicKey).params
            (certificate(it.leafDer).publicKey as java.security.interfaces.ECPublicKey).params != validCurve
        },
        Case(forgedLeaf(harness, LeafVariant(signatureAlgorithm = "SHA384withECDSA")), ValidationEnforcement(leafSignatureAlgorithm = false)) {
            certificate(it.leafDer).sigAlgOID != validParsed.sigAlgOID
        },
        Case(forgedLeaf(harness, LeafVariant(notAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays + 1)))), ValidationEnforcement(leafValidity = false)) {
            val parsed = certificate(it.leafDer)
            Duration.between(parsed.notBefore.toInstant(), parsed.notAfter.toInstant()) > Duration.ofDays(CANON.maximumLeafValidityDays)
        },
        Case(forgedLeaf(harness, LeafVariant(keyUsage = null)), ValidationEnforcement(keyUsage = false)) {
            certificate(it.leafDer).keyUsage == null
        },
        Case(forgedLeaf(harness, LeafVariant(ekuOid = null)), ValidationEnforcement(extendedKeyUsage = false)) {
            certificate(it.leafDer).extendedKeyUsage == null
        },
        Case(forgedLeaf(harness, LeafVariant(includeAki = false)), ValidationEnforcement(authorityKeyIdentifier = false)) {
            certificate(it.leafDer).getExtensionValue(Extension.authorityKeyIdentifier.id) == null
        },
        Case(forgedLeaf(harness, LeafVariant(includeSki = false)), ValidationEnforcement(subjectKeyIdentifier = false)) {
            certificate(it.leafDer).getExtensionValue(Extension.subjectKeyIdentifier.id) == null
        },
        Case(forgedLeaf(harness, LeafVariant(includeDistributionPoint = false)), ValidationEnforcement(distributionPoint = false)) {
            certificate(it.leafDer).getExtensionValue(Extension.cRLDistributionPoints.id) == null
        },
        Case(forgedLeaf(harness, LeafVariant(commonName = "$RUN_ID:rp-syn-wrong")), ValidationEnforcement(commonName = false)) {
            parsedCommonName(certificate(it.leafDer)) != "$RUN_ID:${CANON.online.rpId}"
        },
    )
    cases.forEach { case ->
        fourStep(root, valid, input(harness, case.leaf), case.disabled, parserObservesViolation = case.parserViolation)
    }
}

private fun testCanonicalLeafProfileGapsHaveIndependentFourStepRefusals() {
    requireThat(
        CANON.directCertificateProfileValues.keys == setOf(
            "root_curve",
            "root_signature_hash",
            "root_basic_constraints",
            "root_key_usage",
            "leaf_curve",
            "leaf_signature_hash",
            "leaf_basic_constraints",
            "leaf_key_usage",
            "authority_key_identifier",
            "subject_key_identifier",
            "path",
            "jose_x5c_order",
            "certificate_serial",
            "root_maximum_validity_days",
            "leaf_maximum_validity_days",
            "logical_key_version_purpose_binding",
        ),
    ) { "direct P-256 certificate profile keys changed without an enforcement audit" }
    requireThat(
        CANON.rpAccessCertificateValues.keys == setOf(
            "profile",
            "signature_algorithm",
            "validity_days",
            "validity_semantics",
            "key_usage",
            "extended_key_usage_oid",
            "certificate_signature_hash",
            "subject_cn",
            "authority_key_identifier",
            "subject_key_identifier",
            "chain_order",
            "projection_binding",
            "status_format",
            "status_publish_max_interval_minutes",
            "status_next_update_max_minutes",
            "stale_or_unknown",
        ),
    ) { "RP access certificate profile keys changed without an enforcement audit" }
    requireThat(CANON.leafBasicConstraints == "CA_FALSE")
    requireThat(CANON.certificateSerial == "POSITIVE_128_BIT_OS_CSPRNG_X509_INTEGER")
    requireThat(CANON.rpValiditySemantics == "MAXIMUM_CAPPED_AT_ENVIRONMENT_TEARDOWN_AND_ISSUER_NOT_AFTER")

    val harness = fixtureHarness()
    val root = harness.ca.rootCertificate.der()
    val validLeaf = forgedLeaf(harness, LeafVariant())
    val valid = input(harness, validLeaf)
    val validCertificate = certificate(validLeaf.der())
    requireThat(validCertificate.getExtensionValue(Extension.basicConstraints.id) != null)
    requireThat(validCertificate.basicConstraints == -1)
    requireValid(validateInput(root, valid))

    val canonicalProfile = parsedLeafBinding(validCertificate)
    requireThat(canonicalProfile.accessProfile == CANON.rpAccessCertificateValues.getValue("profile").single())
    requireValid(validateInput(root, valid))
    val obsoleteProfile = forgedLeaf(harness, LeafVariant(accessProfile = "synthetic-rp-access-ca-v1"))
    requireThat(parsedLeafBinding(certificate(obsoleteProfile.der())).accessProfile != CANON.accessCaProfile)
    requireInvalid(validateInput(root, input(harness, obsoleteProfile)))
    println("PROOF canonical access profile accepted and obsolete invented profile refused")

    val nonCriticalCaFalse = forgedLeaf(harness, LeafVariant(basicConstraintsCritical = false))
    requireThat(Extension.basicConstraints.id in certificate(nonCriticalCaFalse.der()).nonCriticalExtensionOIDs.orEmpty())
    requireValid(validateInput(root, input(harness, nonCriticalCaFalse)))
    println("PROOF leaf Basic Constraints CA=false is accepted without inventing criticality")

    val caTrue = forgedLeaf(harness, LeafVariant(basicConstraints = FixtureBasicConstraints.CA_TRUE))
    fourStep(root, valid, input(harness, caTrue), ValidationEnforcement(leafBasicConstraints = false)) {
        val parsed = certificate(it.leafDer)
        parsed.getExtensionValue(Extension.basicConstraints.id) != null && parsed.basicConstraints >= 0
    }
    println("PROOF leaf Basic Constraints CA=true: control accepted, refused, sole enforcement disabled accepted, restored refused")

    val absent = forgedLeaf(harness, LeafVariant(basicConstraints = FixtureBasicConstraints.ABSENT))
    fourStep(root, valid, input(harness, absent), ValidationEnforcement(leafBasicConstraints = false)) {
        certificate(it.leafDer).getExtensionValue(Extension.basicConstraints.id) == null
    }
    println("PROOF leaf Basic Constraints absent: control accepted, refused, sole enforcement disabled accepted, restored refused")

    val overwideSerial = forgedLeaf(harness, LeafVariant(serial = BigInteger.ONE.shiftLeft(128)))
    fourStep(root, valid, input(harness, overwideSerial), ValidationEnforcement(certificateSerial = false)) {
        val parsed = certificate(it.leafDer)
        parsed.serialNumber.signum() > 0 && parsed.serialNumber.bitLength() > 128
    }
    println("PROOF over-128-bit positive serial: control accepted, refused, sole enforcement disabled accepted, restored refused")

    val zeroSerial = forgedLeaf(harness, LeafVariant(serial = BigInteger.ZERO))
    fourStep(root, valid, input(harness, zeroSerial), ValidationEnforcement(certificateSerial = false)) {
        val parsed = certificate(it.leafDer)
        parsed.serialNumber == BigInteger.ZERO && parsed.serialNumber.bitLength() <= 128
    }
    println("PROOF zero serial at legal width: control accepted, refused, sole enforcement disabled accepted, restored refused")

    val negativeSerial = forgedLeaf(harness, LeafVariant(serial = BigInteger.valueOf(-1)))
    fourStep(root, valid, input(harness, negativeSerial), ValidationEnforcement(certificateSerial = false)) {
        val parsed = certificate(it.leafDer)
        parsed.serialNumber.signum() < 0 && parsed.serialNumber.bitLength() <= 128
    }
    println("PROOF negative serial at legal width: control accepted, refused, sole enforcement disabled accepted, restored refused")

    val exactKeyPair = p256()
    val exactBrokerVersion = "${CANON.onlineKeyId}.${independentSha256(exactKeyPair.public.encoded)}"
    val exactKeyLeaf = forgedLeaf(harness, LeafVariant(keyPair = exactKeyPair, leafKeyId = exactBrokerVersion))
    val fabricatedHistoryLeaf = forgedLeaf(
        harness,
        LeafVariant(keyPair = exactKeyPair, leafKeyId = "${CANON.onlineKeyId}.fabricated-history-row"),
    )
    fourStep(
        root,
        input(harness, exactKeyLeaf, expectedLeafKeyId = exactBrokerVersion),
        input(harness, fabricatedHistoryLeaf, expectedLeafKeyId = exactBrokerVersion),
        ValidationEnforcement(keyBinding = false),
    ) {
        val signedKeyId = parsedLeafBinding(certificate(it.leafDer)).leafKeyId
        signedKeyId.startsWith("${CANON.onlineKeyId}.") && signedKeyId != it.expectedLeafKeyId
    }
    println("PROOF exact broker key version: control accepted, fabricated prefix suffix refused, sole enforcement disabled accepted, restored refused")

    val slackRoot = forgedRoot(
        harness,
        notBefore = RUN_START,
        notAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays + 20)),
        bindingRunStart = RUN_START,
        bindingTeardown = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays + 10)),
    )
    val durationBoundary = forgedLeaf(
        harness,
        LeafVariant(notBefore = NOW, notAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays))),
    )
    val durationViolation = forgedLeaf(
        harness,
        LeafVariant(notBefore = NOW, notAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays)).plusSeconds(1)),
    )
    val rootProfileBypassed = ValidationEnforcement(rootProfile = false)
    fourStep(
        slackRoot,
        input(harness, durationBoundary, rootDer = slackRoot),
        input(harness, durationViolation, rootDer = slackRoot),
        ValidationEnforcement(rootProfile = false, leafValidity = false),
        rootProfileBypassed,
    ) {
        val parsed = certificate(it.leafDer)
        Duration.between(parsed.notBefore.toInstant(), parsed.notAfter.toInstant()) >
            Duration.ofDays(CANON.maximumLeafValidityDays) &&
            parsed.notAfter.toInstant() < certificate(it.rootDer).notAfter.toInstant() &&
            parsed.notAfter.toInstant() < parsedRootBinding(certificate(it.rootDer)).teardown
    }
    println("PROOF RP 30-day maximum with slack teardown and issuer notAfter is independently load-bearing")

    val issuerCappedRoot = forgedRoot(
        harness,
        notBefore = RUN_START,
        notAfter = NOW.plus(Duration.ofDays(10)),
        bindingRunStart = RUN_START,
        bindingTeardown = NOW.plus(Duration.ofDays(20)),
    )
    val issuerBoundary = forgedLeaf(harness, LeafVariant(notAfter = NOW.plus(Duration.ofDays(10))))
    val issuerViolation = forgedLeaf(harness, LeafVariant(notAfter = NOW.plus(Duration.ofDays(10)).plusSeconds(1)))
    fourStep(
        issuerCappedRoot,
        input(harness, issuerBoundary, rootDer = issuerCappedRoot),
        input(harness, issuerViolation, rootDer = issuerCappedRoot),
        ValidationEnforcement(rootProfile = false, leafValidity = false),
        rootProfileBypassed,
    ) {
        val parsed = certificate(it.leafDer)
        parsed.notAfter.toInstant() > certificate(it.rootDer).notAfter.toInstant() &&
            parsed.notAfter.toInstant() < parsedRootBinding(certificate(it.rootDer)).teardown &&
            Duration.between(parsed.notBefore.toInstant(), parsed.notAfter.toInstant()) <
            Duration.ofDays(CANON.maximumLeafValidityDays)
    }
    println("PROOF issuer notAfter cap with distant teardown is independently load-bearing")

    val afterTeardown = forgedLeaf(harness, LeafVariant(notAfter = TEARDOWN.plusSeconds(1)))
    fourStep(root, valid, input(harness, afterTeardown), ValidationEnforcement(leafValidity = false)) {
        certificate(it.leafDer).notAfter.toInstant() > TEARDOWN
    }
    println("PROOF leaf beyond teardown: control accepted, refused, sole validity enforcement disabled accepted, restored refused")
}

private fun testBindingPurposeKeyAndExpiryHaveIndependentFourStepRefusals() {
    val harness = fixtureHarness()
    val leaf = forgedLeaf(harness, LeafVariant())
    val valid = input(harness, leaf)
    val root = harness.ca.rootCertificate.der()
    val wrongKey = input(harness, leaf, expectedKey = p256().public.encoded)
    fourStep(root, valid, wrongKey, ValidationEnforcement(keyBinding = false)) {
        !certificate(it.leafDer).publicKey.encoded.contentEquals(it.expectedKey)
    }
    val wrongBinding = input(harness, leaf, expectedBinding = binding(intendedUse = "OTHER_SYNTHETIC_USE"))
    fourStep(
        root,
        valid,
        wrongBinding,
        ValidationEnforcement(rpBinding = false),
    ) { parsedLeafBinding(certificate(it.leafDer)).binding != it.expectedBinding }
    val wrongPurpose = input(harness, leaf, expectedPurpose = AccessPurpose.PROXIMITY_READER_AUTH)
    fourStep(
        root,
        valid,
        wrongPurpose,
        ValidationEnforcement(purpose = false),
    ) { parsedLeafBinding(certificate(it.leafDer)).channel != CANON.proximity.channel }
    val expired = forgedLeaf(harness, LeafVariant(notBefore = RUN_START, notAfter = NOW.minusSeconds(1)))
    fourStep(root, valid, input(harness, expired), ValidationEnforcement(time = false)) {
        try {
            certificate(it.leafDer).checkValidity(Date.from(it.now))
            false
        } catch (_: java.security.cert.CertificateExpiredException) {
            true
        }
    }
}

private data class CanonicalKeyOwner(
    val canonicalPath: String,
    val testName: String?,
    val nonObservableReason: String? = null,
)

private fun testEveryCanonicalKeyHasExactlyOneNamedOwner() {
    val directPrefix = "trust_projection_payload.direct_p256_certificate_profile"
    val rpPrefix = "rp_access_certificate"
    val ownership = listOf(
        CanonicalKeyOwner("$directPrefix.root_curve", "root-run-lifetime"),
        CanonicalKeyOwner("$directPrefix.root_signature_hash", "root-run-lifetime"),
        CanonicalKeyOwner("$directPrefix.root_basic_constraints", "root-run-lifetime"),
        CanonicalKeyOwner("$directPrefix.root_key_usage", "root-run-lifetime"),
        CanonicalKeyOwner("$directPrefix.leaf_curve", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.leaf_signature_hash", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.leaf_basic_constraints", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.leaf_key_usage", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.authority_key_identifier", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.subject_key_identifier", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.path", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$directPrefix.jose_x5c_order", null, "API receives separate leaf and root values, not a JOSE x5c array"),
        CanonicalKeyOwner("$directPrefix.certificate_serial", "canonical-leaf-profile-gaps-four-step"),
        CanonicalKeyOwner("$directPrefix.root_maximum_validity_days", "root-run-lifetime"),
        CanonicalKeyOwner("$directPrefix.leaf_maximum_validity_days", "canonical-leaf-profile-gaps-four-step"),
        CanonicalKeyOwner("$directPrefix.logical_key_version_purpose_binding", "canonical-leaf-profile-gaps-four-step"),
        CanonicalKeyOwner("$rpPrefix.profile", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.signature_algorithm", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.validity_days", "canonical-leaf-profile-gaps-four-step"),
        CanonicalKeyOwner("$rpPrefix.validity_semantics", "canonical-leaf-profile-gaps-four-step"),
        CanonicalKeyOwner("$rpPrefix.key_usage", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.extended_key_usage_oid", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.certificate_signature_hash", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.subject_cn", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.authority_key_identifier", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.subject_key_identifier", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.chain_order", null, "API receives separate leaf and root values, not an ordered certificate chain"),
        CanonicalKeyOwner("$rpPrefix.projection_binding", "typed-broker-rfc5280-distinct-bindings"),
        CanonicalKeyOwner("$rpPrefix.status_format", "revocation-publication"),
        CanonicalKeyOwner("$rpPrefix.status_publish_max_interval_minutes", "revocation-publication"),
        CanonicalKeyOwner("$rpPrefix.status_next_update_max_minutes", "revocation-publication"),
        CanonicalKeyOwner("$rpPrefix.stale_or_unknown", "stale-crl-no-presentation-call"),
    )
    val canonicalPaths = CANON.directCertificateProfileValues.keys.map { "$directPrefix.$it" }.toSet() +
        CANON.rpAccessCertificateValues.keys.map { "$rpPrefix.$it" }.toSet()
    requireThat(ownership.map { it.canonicalPath }.toSet() == canonicalPaths) {
        "canonical ownership map does not exactly cover current canon"
    }
    requireThat(ownership.map { it.canonicalPath }.distinct().size == ownership.size) {
        "a canonical key has more than one ownership row"
    }
    val executable = TESTS.map { it.name }.toSet()
    ownership.forEach { row ->
        requireThat((row.testName == null) xor (row.nonObservableReason == null)) {
            "${row.canonicalPath} must have exactly one owner or one non-observable justification"
        }
        row.testName?.let { requireThat(it in executable) { "${row.canonicalPath} names missing test $it" } }
        println("CANONICAL_OWNER ${row.canonicalPath} => ${row.testName ?: "NON_OBSERVABLE: ${row.nonObservableReason}"}")
    }
}

private fun testRootPinHasIndependentFourStepRefusal() {
    val harness = fixtureHarness()
    val validLeaf = forgedLeaf(harness, LeafVariant())
    val root = harness.ca.rootCertificate.der()
    val otherHarness = fixtureHarness()
    val otherLeaf = forgedLeaf(otherHarness, LeafVariant())
    fourStep(
        root,
        input(harness, validLeaf),
        input(otherHarness, otherLeaf),
        ValidationEnforcement(rootPin = false),
    ) {
        try {
            certificate(it.leafDer).verify(certificate(root).publicKey)
            false
        } catch (_: java.security.GeneralSecurityException) {
            true
        }
    }
}

private fun testForeignRootsArePinnedBeforeBindingDecode() {
    val authorised = fixtureHarness()
    val expectedRoot = authorised.ca.rootCertificate.der()
    val foreignRunId = "run-999999999999999999999999"
    val foreign = fixtureHarness(foreignRunId)
    val foreignLeaf = forgedLeaf(
        foreign,
        LeafVariant(runId = RUN_ID, commonName = "$RUN_ID:${CANON.online.rpId}"),
    )

    val metadataLessRoot = selfSignedRootWithoutBinding(foreign)
    val metadataLessCertificate = certificate(metadataLessRoot)
    requireThat(
        metadataLessCertificate.criticalExtensionOIDs.orEmpty() ==
            setOf(Extension.basicConstraints.id, Extension.keyUsage.id),
    ) { "foreign metadata-less root unexpectedly carries an application binding" }
    val metadataLessInput = input(foreign, foreignLeaf, rootDer = metadataLessRoot)
    requireFinding(validateInput(expectedRoot, metadataLessInput), "WRONG_ROOT")
    requireFinding(
        validateInput(expectedRoot, metadataLessInput, ValidationEnforcement(rootPin = false)),
        "WRONG_ROOT_PROFILE",
    )

    val metadataRoot = foreign.ca.rootCertificate.der()
    val parsedMetadata = parsedRootBinding(certificate(metadataRoot))
    requireThat(parsedMetadata.runId == foreignRunId && parsedMetadata.runId != RUN_ID) {
        "foreign private-OID binding was not independently parsed as the other run"
    }
    val metadataInput = input(foreign, foreignLeaf, rootDer = metadataRoot)
    requireFinding(validateInput(expectedRoot, metadataInput), "WRONG_ROOT")
    requireFinding(
        validateInput(expectedRoot, metadataInput, ValidationEnforcement(rootPin = false)),
        "WRONG_ROOT_PROFILE",
    )
}

private fun testCrlSignatureProfileFreshnessAndStatusHaveIndependentFourStepRefusals() {
    val harness = fixtureHarness()
    val leaf = forgedLeaf(harness, LeafVariant())
    val validCrl = forgedCrl(harness)
    val valid = input(harness, leaf, validCrl)
    val root = harness.ca.rootCertificate.der()
    fourStep(root, valid, input(harness, leaf, forgedCrl(harness, wrongSigner = true)), ValidationEnforcement(crlSignature = false)) {
        try {
            crl(it.crlDer).verify(certificate(it.rootDer).publicKey)
            false
        } catch (_: java.security.GeneralSecurityException) {
            true
        }
    }
    fourStep(root, valid, input(harness, leaf, forgedCrl(harness, number = null)), ValidationEnforcement(crlProfile = false)) {
        crl(it.crlDer).getExtensionValue(Extension.cRLNumber.id) == null
    }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, signatureAlgorithm = "SHA384withECDSA")),
        ValidationEnforcement(crlProfile = false),
    ) { crl(it.crlDer).sigAlgOID != ECDSA_SHA256_OID }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, includeAki = false)),
        ValidationEnforcement(crlProfile = false),
    ) { crl(it.crlDer).getExtensionValue(Extension.authorityKeyIdentifier.id) == null }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, mismatchedAki = true)),
        ValidationEnforcement(crlProfile = false),
    ) { crl(it.crlDer).getExtensionValue(Extension.authorityKeyIdentifier.id) != null }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, criticalExtensionOid = "1.3.6.1.4.1.55555.99.1")),
        ValidationEnforcement(crlProfile = false),
    ) { !crl(it.crlDer).criticalExtensionOIDs.isNullOrEmpty() }
    fourStep(
        root,
        valid,
        input(
            harness,
            leaf,
            forgedCrl(
                harness,
                revokedSerial = positive128BitSerial(),
                criticalEntryExtensionOid = "1.3.6.1.4.1.55555.99.2",
            ),
        ),
        ValidationEnforcement(crlProfile = false),
    ) { crl(it.crlDer).revokedCertificates.orEmpty().any { entry -> !entry.criticalExtensionOIDs.isNullOrEmpty() } }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, thisUpdate = NOW.minus(Duration.ofHours(25)), nextUpdate = NOW.minus(Duration.ofHours(1)))),
        ValidationEnforcement(crlFreshness = false),
    ) { crl(it.crlDer).nextUpdate.toInstant() <= it.now }
    fourStep(
        root,
        valid,
        input(harness, leaf, forgedCrl(harness, revokedSerial = certificate(leaf.der()).serialNumber)),
        ValidationEnforcement(status = false),
    ) { crl(it.crlDer).isRevoked(certificate(it.leafDer)) }
}

private fun testPresenterSuppliedDecodeFailuresReturnTypedRefusals() {
    val harness = fixtureHarness()
    val root = harness.ca.rootCertificate.der()
    val validLeaf = forgedLeaf(harness, LeafVariant())
    requireValid(validateInput(root, input(harness, validLeaf)))

    val malformedLeafCases = linkedMapOf(
        "basic-constraints" to LeafVariant(malformedExtensions = setOf(Extension.basicConstraints.id)),
        "key-usage" to LeafVariant(malformedExtensions = setOf(Extension.keyUsage.id)),
        "extended-key-usage" to LeafVariant(malformedExtensions = setOf(Extension.extendedKeyUsage.id)),
        "authority-key-identifier" to LeafVariant(malformedExtensions = setOf(Extension.authorityKeyIdentifier.id)),
        "subject-key-identifier" to LeafVariant(malformedExtensions = setOf(Extension.subjectKeyIdentifier.id)),
        "crl-distribution-point" to LeafVariant(malformedExtensions = setOf(Extension.cRLDistributionPoints.id)),
        "leaf-binding" to LeafVariant(malformedBinding = true),
    )
    malformedLeafCases.forEach { (decoder, variant) ->
        val result = validateInput(root, input(harness, forgedLeaf(harness, variant)))
        requireTypedInvalid(result)
        println("PROOF presenter leaf decoder $decoder returned typed finding ${result.finding?.name}")
    }

    val malformedRoot = forgedRoot(
        harness,
        notBefore = RUN_START,
        notAfter = TEARDOWN.plus(Duration.ofDays(CANON.rootTailDays)),
        bindingRunStart = RUN_START,
        bindingTeardown = TEARDOWN,
        malformedBinding = true,
    )
    val malformedRootResult = validateInput(malformedRoot, input(harness, validLeaf, rootDer = malformedRoot))
    requireTypedInvalid(malformedRootResult)
    println("PROOF presenter root binding decoder returned typed finding ${malformedRootResult.finding?.name}")

    val negativeNumberCrl = forgedCrl(harness, number = BigInteger.valueOf(-1))
    val parsedNegativeNumber = ASN1Integer.getInstance(
        ASN1Primitive.fromByteArray(
            ASN1OctetString.getInstance(crl(negativeNumberCrl).getExtensionValue(Extension.cRLNumber.id)).octets,
        ),
    ).value
    requireThat(parsedNegativeNumber.signum() < 0) { "real CRL parser did not preserve the negative cRLNumber" }
    val negativeNumberResult = validateInput(root, input(harness, validLeaf, crlDer = negativeNumberCrl))
    requireTypedInvalid(negativeNumberResult)
    println("PROOF negative cRLNumber=$parsedNegativeNumber returned typed finding ${negativeNumberResult.finding?.name}")
}

private fun testCrlRollbackHasIndependentFourStepRefusal() {
    val harness = fixtureHarness()
    val leaf = forgedLeaf(harness, LeafVariant())
    val high = forgedCrl(harness, number = BigInteger.TWO)
    val low = forgedCrl(harness, number = BigInteger.ONE)
    val root = harness.ca.rootCertificate.der()
    fun validateOn(validator: RpAccessValidator, crlDer: ByteArray, enforcement: ValidationEnforcement): ValidationResult =
        validator.validateWithEnforcement(
            leaf.der(),
            root,
            crlDer,
            leaf.reference,
            CANON.profileId,
            RUN_ID,
            binding(),
            AccessPurpose.ONLINE_OPENID4VP,
            leaf.reference.leafKeyId,
            certificate(leaf.der()).publicKey.encoded,
            NOW,
            enforcement,
        )

    requireValid(validateInput(root, input(harness, leaf, high)))
    val enforced = RpAccessValidator(root)
    requireValid(validateOn(enforced, high, ValidationEnforcement()))
    requireThat(crlNumber(crl(low)) < crlNumber(crl(high)))
    requireInvalid(validateOn(enforced, low, ValidationEnforcement()))
    val disabled = RpAccessValidator(root)
    requireValid(validateOn(disabled, high, ValidationEnforcement()))
    requireValid(validateOn(disabled, low, ValidationEnforcement(crlRollback = false)))
    val restored = RpAccessValidator(root)
    requireValid(validateOn(restored, high, ValidationEnforcement()))
    requireInvalid(validateOn(restored, low, ValidationEnforcement()))
}

private fun testIssuanceIsIdempotentAndConflictingReplayRefuses() {
    val harness = typedBrokerHarness()
    val first = harness.ca.issue(request(harness))
    val second = harness.ca.issue(request(harness))
    requireThat(first.der().contentEquals(second.der()))
    requireThat(first.reference == second.reference)
    requireRefused {
        harness.ca.issue(request(harness, requestedNotAfter = NOW.plus(Duration.ofDays(1))))
    }
}

private fun testRevocationPublishesImmediatelyAndLocalValidationRefuses() {
    val harness = typedBrokerHarness()
    val issued = harness.ca.issue(request(harness))
    requireValid(validate(harness, issued))
    val crl = harness.ca.revoke(issued.reference)
    requireThat(Duration.between(harness.clock.now, crl.publishedAt) <= Duration.ofMinutes(CANON.crlPublishMinutes))
    requireThat(Duration.between(crl.thisUpdate, crl.nextUpdate) <= Duration.ofMinutes(CANON.crlNextUpdateMinutes))
    requireThat(crl(crl.der()).isRevoked(certificate(issued.der())))
    requireInvalid(validate(harness, issued, crl))
    val parsed = crl(crl.der())
    requireThat(parsed.version == 2)
    requireThat(parsed.getExtensionValue(Extension.cRLNumber.id) != null)
    requireThat(crl.artefactId == "STATUS_RP_ACCESS_CRL")
    parsed.verify(certificate(harness.ca.rootCertificate.der()).publicKey)

    // ADP-12: malformed serialHex in revoke() must throw typed RequestRefused(UNKNOWN_CERTIFICATE).
    val badSerialFailure = runCatching {
        harness.ca.revoke(issued.reference.copy(serialHex = "not-valid-hex!"))
    }.exceptionOrNull()
    requireThat(badSerialFailure is RequestRefused && badSerialFailure.reason == Refusal.UNKNOWN_CERTIFICATE) {
        "expected RequestRefused(UNKNOWN_CERTIFICATE) for bad serialHex, got $badSerialFailure"
    }

    // ADP-04: refreshCrl() refreshes CRL past 24h while preserving revocations.
    val refreshHarness = fixtureHarness()
    val keptLeaf = refreshHarness.ca.issue(request(refreshHarness, requestId = "request-kept-leaf"))
    val revokedLeaf = refreshHarness.ca.issue(
        request(
            refreshHarness,
            requestId = "request-revoked-leaf",
            rpBinding = binding(CANON.proximity),
            purpose = AccessPurpose.PROXIMITY_READER_AUTH,
            keyBinding = refreshHarness.readerKey,
        ),
    )
    val afterRevoke = refreshHarness.ca.revoke(revokedLeaf.reference)
    refreshHarness.clock.now = NOW.plus(Duration.ofHours(25))
    requireFinding(validate(refreshHarness, keptLeaf, afterRevoke), "STALE_CRL")
    val refreshed = refreshHarness.ca.refreshCrl()
    requireThat(refreshed.number == afterRevoke.number.add(BigInteger.ONE))
    requireValid(validate(refreshHarness, keptLeaf, refreshed))
    requireFinding(validate(refreshHarness, revokedLeaf, refreshed), "REVOKED")
}

private fun testIssuanceSigningFailureLeavesNoStateAndRetrySucceeds() {
    val clock = MutableClock()
    val broker = FixtureCaBroker(failOnSignCall = 3)
    val ca = SyntheticRpAccessCa(horizon(), broker, clock)
    val keyPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(keyPair.public.encoded)}", keyPair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:issue-failure-control", p256().public.encoded)
    val harness = Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, broker)
    val attempted = request(harness, requestId = "request-one-shot-issue-failure")

    try {
        ca.issue(attempted)
        throw AssertionError("injected issuance signer failure did not escape")
    } catch (failure: IllegalStateException) {
        requireThat(failure.message?.contains("injected signer failure") == true)
    }

    val retried = ca.issue(attempted)
    requireValid(validate(harness, retried))
    requireThat(ca.issue(attempted).der().contentEquals(retried.der()))
    println("PROOF issue: signer failure committed no request, serial or SPKI-channel state; exact retry issued and idempotently replayed")
}

private fun testRevocationSigningFailureLeavesNoStateAndRetryPublishes() {
    val clock = MutableClock()
    val broker = FixtureCaBroker(failOnSignCall = 4)
    val ca = SyntheticRpAccessCa(horizon(), broker, clock)
    val keyPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(keyPair.public.encoded)}", keyPair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:revocation-failure-control", p256().public.encoded)
    val harness = Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, broker)
    val issued = ca.issue(request(harness, requestId = "request-one-shot-revoke-failure"))
    val prior = ca.publishedCrl()

    try {
        ca.revoke(issued.reference)
        throw AssertionError("injected revocation signer failure did not escape")
    } catch (failure: IllegalStateException) {
        requireThat(failure.message?.contains("injected signer failure") == true)
    }
    val afterFailure = ca.publishedCrl()
    requireThat(afterFailure.number == prior.number && afterFailure.der().contentEquals(prior.der()))
    requireThat(!crl(afterFailure.der()).isRevoked(certificate(issued.der())))

    val retried = ca.revoke(issued.reference)
    requireThat(retried.number > prior.number)
    requireThat(crl(retried.der()).isRevoked(certificate(issued.der())))
    requireThat(ca.revoke(issued.reference).der().contentEquals(retried.der()))
    proveCrlPublicationSlaAndMonotonicClockCheck()
    println("PROOF revoke/publication: first signer failure left CRL ${prior.number} byte-identical and unrevoked; retry published ${retried.number} containing the leaf")
}

private fun proveCrlPublicationSlaAndMonotonicClockCheck() {
    val clock = MutableClock()
    val innerBroker = FixtureCaBroker()
    var advanceOnSign: Duration = Duration.ZERO
    val slowBroker = object : CaKeyBroker {
        override val keyVersionId: String get() = innerBroker.keyVersionId
        override fun publicKeySpki(): ByteArray = innerBroker.publicKeySpki()
        override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray {
            val sig = innerBroker.signCertificateOrCrl(tbsDer)
            if (advanceOnSign != Duration.ZERO) {
                clock.now = clock.now.plus(advanceOnSign)
            }
            return sig
        }
    }
    val ca = SyntheticRpAccessCa(horizon(), slowBroker, clock)
    val keyPair = p256()
    val online = OnlineLeafKeyBinding("${CANON.onlineKeyId}.${independentSha256(keyPair.public.encoded)}", keyPair.public.encoded)
    val reader = ReaderAuthLeafKeyBinding("reader-device-local:sla-control", p256().public.encoded)
    val harness = Harness(clock, ca, RpAccessValidator(ca.rootCertificate.der()), online, reader, null)
    val issued = ca.issue(request(harness, requestId = "request-sla-check"))
    val prior = ca.publishedCrl()

    // Exceeding the 15-minute publication SLA during signing must fail without mutating CRL state.
    advanceOnSign = Duration.ofMinutes(16)
    requireThat(runCatching { ca.revoke(issued.reference) }.exceptionOrNull() is IllegalStateException) {
        "expected SLA failure when signing elapsed > 15 minutes"
    }
    requireThat(ca.publishedCrl().number == prior.number) { "CRL number advanced after SLA failure" }
    requireThat(!crl(ca.publishedCrl().der()).isRevoked(certificate(issued.der()))) { "leaf revoked after SLA failure" }

    // Clock moving backwards during signing must fail in createCrl().
    clock.now = NOW
    advanceOnSign = Duration.ofSeconds(-5)
    requireThat(runCatching { ca.revoke(issued.reference) }.exceptionOrNull() is IllegalStateException) {
        "expected failure when clock moved backwards during CRL signing"
    }
    requireThat(ca.publishedCrl().number == prior.number)

    // Within SLA succeeds.
    clock.now = NOW
    advanceOnSign = Duration.ofMinutes(15)
    val published = ca.revoke(issued.reference)
    requireThat(published.number == prior.number.add(BigInteger.ONE))
    requireThat(published.publishedAt == NOW.plus(Duration.ofMinutes(15)))
}

private fun testRejectedValidationDoesNotAdvanceCrlRollbackState() {
    val harness = fixtureHarness()
    val issued = harness.ca.issue(request(harness, requestId = "request-validator-state"))
    val root = harness.ca.rootCertificate.der()
    fun validateCrl(crlDer: ByteArray): ValidationResult = harness.validator.validate(
        issued.der(),
        root,
        crlDer,
        issued.reference,
        CANON.profileId,
        RUN_ID,
        binding(),
        AccessPurpose.ONLINE_OPENID4VP,
        harness.onlineKey.keyVersionId,
        harness.onlineKey.publicKeySpki,
        NOW,
    )
    val unauthenticatedHigh = forgedCrl(
        harness,
        number = BigInteger.TEN,
        wrongSigner = true,
    )
    requireFinding(validateCrl(unauthenticatedHigh), "WRONG_CRL_SIGNATURE")

    val lowerClean = forgedCrl(harness, number = BigInteger.ONE)
    requireValid(validateCrl(lowerClean))
    requireValid(validateCrl(lowerClean))

    val highRevoked = forgedCrl(
        harness,
        number = BigInteger.TWO,
        revokedSerial = certificate(issued.der()).serialNumber,
    )
    requireFinding(validateCrl(highRevoked), "REVOKED")
    requireFinding(validateCrl(lowerClean), "CRL_ROLLBACK")
    println("PROOF validator rollback head: unauthenticated CRL 10 left no head; clean CRL 1 succeeded; authentic revoking CRL 2 advanced head and blocked rollback to CRL 1")
}

private fun testStaleCrlRefusesWithoutPresentationNetworkCall() {
    val harness = typedBrokerHarness()
    val issued = harness.ca.issue(request(harness))
    val crl = harness.ca.publishedCrl()
    harness.clock.now = crl.nextUpdate
    requireThat(crl(crl.der()).nextUpdate.toInstant() <= harness.clock.now)
    requireInvalid(validate(harness, issued, crl, now = harness.clock.now))
}

private fun testCrossProfileRunAndChannelReplayRefuse() {
    val harness = typedBrokerHarness()
    requireRefused { harness.ca.issue(request(harness, profileId = "production")) }
    requireRefused { harness.ca.issue(request(harness, runId = "run-999999999999999999999999")) }
    harness.ca.issue(request(harness))
    requireRefused {
        harness.ca.issue(
            request(
                harness,
                requestId = "request-cross-channel",
                purpose = AccessPurpose.PROXIMITY_READER_AUTH,
                keyBinding = ReaderAuthLeafKeyBinding("reader-device-local:bad-reuse", harness.onlineKey.publicKeySpki),
            ),
        )
    }

    // F-07: Cross-RP key reuse on proximity channel must be refused, while same-RP renewal succeeds.
    val readerKey = harness.readerKey
    val proximityA = binding(CANON.proximity)
    val proximityB = proximityA.copy(rpId = "rp-syn-other-reader")
    harness.ca.issue(
        request(
            harness,
            requestId = "request-reader-a",
            rpBinding = proximityA,
            purpose = AccessPurpose.PROXIMITY_READER_AUTH,
            keyBinding = readerKey,
        ),
    )
    // Same-RP renewal with same key succeeds.
    harness.ca.issue(
        request(
            harness,
            requestId = "request-reader-a-renew",
            rpBinding = proximityA,
            purpose = AccessPurpose.PROXIMITY_READER_AUTH,
            keyBinding = readerKey,
        ),
    )
    // Different RP reusing same SPKI is refused.
    requireThat(
        refusalReason {
            harness.ca.issue(
                request(
                    harness,
                    requestId = "request-reader-b-reuse",
                    rpBinding = proximityB,
                    purpose = AccessPurpose.PROXIMITY_READER_AUTH,
                    keyBinding = readerKey,
                ),
            )
        } == Refusal.CROSS_CHANNEL_KEY_REUSE,
    ) { "cross-RP key reuse must be refused" }

    // F-07: CA public key used as leaf key must be refused.
    val caSpki = certificate(harness.ca.rootCertificate.der()).publicKey.encoded
    requireThat(
        refusalReason {
            harness.ca.issue(
                request(
                    harness,
                    requestId = "request-ca-key-as-online-leaf",
                    keyBinding = OnlineLeafKeyBinding(
                        "${CANON.onlineKeyId}.${independentSha256(caSpki)}",
                        caSpki,
                    ),
                ),
            )
        } == Refusal.WRONG_KEY_BINDING,
    ) { "CA public key as online leaf must be refused" }
    requireThat(
        refusalReason {
            harness.ca.issue(
                request(
                    harness,
                    requestId = "request-ca-key-as-reader-leaf",
                    rpBinding = proximityA,
                    purpose = AccessPurpose.PROXIMITY_READER_AUTH,
                    keyBinding = ReaderAuthLeafKeyBinding("reader-device-local:ca-key", caSpki),
                ),
            )
        } == Refusal.WRONG_KEY_BINDING,
    ) { "CA public key as reader leaf must be refused" }
}

private fun testRealCaAttemptIsRefusedWithNoRouteOrFallback() {
    val harness = typedBrokerHarness()
    val endpoint = URI("https://production.access-ca.example/issue")
    val decision = harness.ca.attemptRealCa(endpoint)
    requireThat(decision is RouteAttempt.Refused && decision.attemptedEndpoint == endpoint)
    requireThat(SyntheticRpAccessCa::class.java.declaredConstructors.all { constructor ->
        constructor.parameterTypes.none { URI::class.java.isAssignableFrom(it) || java.net.http.HttpClient::class.java.isAssignableFrom(it) }
    })
}

private fun testRootLifetimeAndSingleKeyVersionAreRunCapped() {
    val harness = typedBrokerHarness()
    val root = certificate(harness.ca.rootCertificate.der())
    requireThat(root.notBefore.toInstant() == RUN_START)
    requireThat(root.notAfter.toInstant() == TEARDOWN.plus(Duration.ofDays(CANON.rootTailDays)))
    requireThat(Duration.between(root.notBefore.toInstant(), root.notAfter.toInstant()) <= Duration.ofDays(CANON.maximumRootDays))
    val rootBinding = parsedRootBinding(root)
    requireThat(rootBinding.accessProfile == CANON.accessCaProfile)
    requireThat(rootBinding.profileId == CANON.profileId)
    requireThat(rootBinding.runId == RUN_ID)
    requireThat(rootBinding.runStart == RUN_START)
    requireThat(rootBinding.teardown == TEARDOWN)
    requireThat(CANON.directCertificateProfileValues.getValue("root_curve") == listOf("P_256"))
    requireThat((root.publicKey as java.security.interfaces.ECPublicKey).params.curve.field.fieldSize == 256)
    requireThat(root.sigAlgOID == "1.2.840.10045.4.3.2")
    requireThat(root.basicConstraints == 0)
    requireThat(root.keyUsage?.let { usage ->
        usage.size >= 7 && usage[5] && usage[6] && usage.indices.filter { it != 5 && it != 6 }.none { usage[it] }
    } == true)
    val firstVersion = harness.ca.rootCertificate.keyVersionId
    harness.ca.issue(request(harness))
    harness.ca.issue(request(harness, requestId = "request-0002"))
    requireThat(harness.ca.rootCertificate.keyVersionId == firstVersion)

    val maximumHorizon = RunHorizon(CANON.profileId, RUN_ID, RUN_START, RUN_START.plus(Duration.ofDays(30)))
    val maximumRoot = certificate(SyntheticRpAccessCa(maximumHorizon, FixtureCaBroker(), MutableClock(RUN_START)).rootCertificate.der())
    requireThat(Duration.between(maximumRoot.notBefore.toInstant(), maximumRoot.notAfter.toInstant()) == Duration.ofDays(CANON.maximumRootDays))

    try {
        SyntheticRpAccessCa(maximumHorizon, FixtureCaBroker(ec("secp384r1")), MutableClock(RUN_START))
        throw AssertionError("non-P-256 CA key produced a synthetic root")
    } catch (_: IllegalArgumentException) {
        // The CA-key boundary, not a test-constructed root, enforces the canonical curve.
    }
}

private fun testRelabelledReferenceCannotChangeCertificateProjectionOrChannel() {
    val harness = typedBrokerHarness()
    val issued = harness.ca.issue(request(harness))
    val relabelledBinding = RpBinding(
        rpId = CANON.online.rpId,
        serviceId = CANON.proximity.serviceId,
        serviceInstanceId = CANON.proximity.serviceInstanceId,
        intendedUse = CANON.proximity.intendedUse,
        policyVersion = CANON.proximity.policyVersion,
        allowedAttributesSha256 = CANON.proximity.allowedAttributesSha256,
    )
    val relabelled = issued.reference.copy(
        leafKeyId = "reader-device-local:forged-label",
        purpose = AccessPurpose.PROXIMITY_READER_AUTH,
        binding = relabelledBinding,
    )
    val signed = parsedLeafBinding(certificate(issued.der()))
    requireThat(signed.binding != relabelled.binding)
    requireThat(signed.channel != CANON.proximity.channel)
    requireThat(signed.leafKeyId != relabelled.leafKeyId)
    requireInvalid(
        harness.validator.validate(
            issued.der(),
            harness.ca.rootCertificate.der(),
            harness.ca.publishedCrl().der(),
            relabelled,
            CANON.profileId,
            RUN_ID,
            relabelledBinding,
            AccessPurpose.PROXIMITY_READER_AUTH,
            relabelled.leafKeyId,
            certificate(issued.der()).publicKey.encoded,
            NOW,
        ),
    )
}

private fun testCrossRunRootIsRejectedEvenWhenInstalledAsExpectedRoot() {
    val control = fixtureHarness()
    val controlLeaf = forgedLeaf(control, LeafVariant())
    requireValid(validateInput(control.ca.rootCertificate.der(), input(control, controlLeaf)))

    val otherRun = "run-999999999999999999999999"
    val other = fixtureHarness(otherRun)
    val falselyClaimedLeaf = forgedLeaf(
        other,
        LeafVariant(runId = RUN_ID, commonName = "$RUN_ID:${CANON.online.rpId}"),
    )
    val attack = input(other, falselyClaimedLeaf, rootDer = other.ca.rootCertificate.der())
    val parsedRoot = parsedRootBinding(certificate(attack.rootDer))
    requireThat(parsedRoot.runId == otherRun && parsedRoot.runId != RUN_ID)
    requireInvalid(validateInput(attack.rootDer, attack))
    requireValid(validateInput(attack.rootDer, attack, ValidationEnforcement(rootProfile = false)))
    requireInvalid(validateInput(attack.rootDer, attack))
}

private fun testOverlongIssuanceIsRefusedInsteadOfTruncated() {
    val harness = typedBrokerHarness()
    val maximumHorizonHarness = maximumLeafHorizonHarness()
    val exactMaximum = maximumHorizonHarness.ca.issue(
        request(
            maximumHorizonHarness,
            requestId = "request-exact-maximum-validity",
            requestedNotAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays)),
        ),
    )
    requireThat(
        Duration.between(certificate(exactMaximum.der()).notBefore.toInstant(), certificate(exactMaximum.der()).notAfter.toInstant()) ==
            Duration.ofDays(CANON.maximumLeafValidityDays),
    )
    requireRefused {
        maximumHorizonHarness.ca.issue(
            request(
                maximumHorizonHarness,
                requestId = "request-overlong-30-days-plus-one-second",
                requestedNotAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays)).plusSeconds(1),
            ),
        )
    }
    requireRefused {
        harness.ca.issue(
            request(
                harness,
                requestId = "request-after-teardown",
                requestedNotAfter = TEARDOWN.plusSeconds(1),
            ),
        )
    }
    val boundary = harness.ca.issue(request(harness, requestId = "request-at-teardown", requestedNotAfter = TEARDOWN))
    requireThat(certificate(boundary.der()).notAfter.toInstant() == TEARDOWN)

    val sharedPair = p256()
    val refusedOnlineKey = OnlineLeafKeyBinding(
        "${CANON.onlineKeyId}.${independentSha256(sharedPair.public.encoded)}",
        sharedPair.public.encoded,
    )
    val legitimateReaderKey = ReaderAuthLeafKeyBinding("reader-device-local:after-refusal", sharedPair.public.encoded)
    val retriedRequestId = "request-refused-must-leave-no-state"
    requireRefused {
        harness.ca.issue(
            request(
                harness,
                requestId = retriedRequestId,
                keyBinding = refusedOnlineKey,
                requestedNotAfter = NOW.plus(Duration.ofDays(CANON.maximumLeafValidityDays)).plusSeconds(1),
            ),
        )
    }
    val readerBinding = binding(CANON.proximity)
    val reader = harness.ca.issue(
        request(
            harness,
            requestId = retriedRequestId,
            rpBinding = readerBinding,
            purpose = AccessPurpose.PROXIMITY_READER_AUTH,
            keyBinding = legitimateReaderKey,
            requestedNotAfter = TEARDOWN,
        ),
    )
    requireValid(
        validate(
            harness,
            reader,
            expectedBinding = readerBinding,
            expectedLeafKeyId = legitimateReaderKey.keyId,
            expectedKey = legitimateReaderKey.publicKeySpki,
        ),
    )
    println("PROOF refused overlong request left neither channel binding nor replay-map entry; same ID/SPKI ReaderAuth issuance succeeded")
}

private fun testControlMatrixClosesOverExecutableRefusalTests() {
    val rows = Files.readAllLines(Path.of("control-matrix.tsv"))
    requireThat(rows.first() == "control_id\tcanonical_anchor\ttest_name")
    val parsed = rows.drop(1).map { row ->
        row.split('\t').also { requireThat(it.size == 3) { "invalid control row: $row" } }
    }
    requireThat(parsed.map { it[0] }.toSet().size == parsed.size)
    requireThat(parsed.all { it[1].startsWith("docs/") || it[1].startsWith("baseline/") })
    val repositoryRoot = Path.of(requireNotNull(System.getProperty("bgow.repository.root")))
    parsed.forEach { row ->
        val anchor = row[1]
        val path = anchor.substringBeforeLast(':')
        val lineNumber = anchor.substringAfterLast(':').toInt()
        val sourceLines = Files.readAllLines(repositoryRoot.resolve(path))
        requireThat(lineNumber in 1..sourceLines.size) { "anchor is outside its source: $anchor" }
        val resolved = sourceLines[lineNumber - 1]
        requireThat(resolved.any(Char::isLetterOrDigit)) { "anchor resolves to no substantive control: $anchor" }
        println("ANCHOR ${row[0]} $anchor => ${resolved.trim()}")
    }
    val executable = TESTS.map { it.name }.toSet()
    requireThat(parsed.all { it[2] in executable }) { "control matrix names a missing test" }
    requireThat(parsed.map { it[2] }.toSet() == executable - "control-matrix-closure") {
        "every executable refusal test must have exactly one canonical control row"
    }
}

// SYNTHETIC_FULL_V1 actor separation. The expected actor set is written here as
// an independent literal; it is not read from the adapter it checks.
private val FULL_ACTOR_IDS = listOf(
    "RP-SYN-BROWSER-INTERMEDIARY",
    "RP-SYN-DEMO-MEMBERSHIP-A",
    "RP-SYN-DEMO-MEMBERSHIP-B",
    "RP-SYN-TS12-PAYMENT",
)

private class FullActorHarness(val actor: OnlineActor) {
    val clock = MutableClock()
    val broker = FixtureCaBroker()
    val horizon = RunHorizon(FULL_PROFILE_ID, RUN_ID, RUN_START, TEARDOWN, AccessSelection.SYNTHETIC_FULL_V1)
    val ca = SyntheticRpAccessCa(horizon, broker, clock)
    val keyPair = p256()
    val key = OnlineLeafKeyBinding(
        "${actor.keyId}.${independentSha256(keyPair.public.encoded)}",
        keyPair.public.encoded,
        actor,
    )

    fun binding(rpId: String = actor.rpId): RpBinding = RpBinding(
        rpId = rpId,
        serviceId = "urn:bgow:synthetic:service:${actor.actorId.lowercase()}",
        serviceInstanceId = "${actor.rpId}-instance-01",
        intendedUse = "FULL_ONLINE_PRESENTATION",
        policyVersion = "full-1.0",
        allowedAttributesSha256 = independentSha256("${actor.actorId}-allowed-attributes".toByteArray()),
    )

    fun request(
        requestId: String = "full-request-0001",
        rpBinding: RpBinding = binding(),
        keyBinding: LeafKeyBinding = key,
        actorDomain: String = actor.domain,
    ): IssueRequest = IssueRequest(
        requestId,
        FULL_PROFILE_ID,
        RUN_ID,
        rpBinding,
        AccessPurpose.ONLINE_OPENID4VP,
        keyBinding,
        NOW,
        TEARDOWN,
        actorDomain,
    )

    fun validator(published: Set<String>? = null): RpAccessValidator =
        RpAccessValidator(ca.rootCertificate.der(), published)

    fun validate(
        issued: IssuedAccessCertificate,
        expectedActor: OnlineActor? = actor,
        validator: RpAccessValidator = validator(),
        expectedKeyId: String = key.keyVersionId,
        expectedKey: ByteArray = key.publicKeySpki,
    ): ValidationResult = validator.validate(
        issued.der(),
        ca.rootCertificate.der(),
        ca.publishedCrl().der(),
        issued.reference,
        FULL_PROFILE_ID,
        RUN_ID,
        issued.reference.binding,
        AccessPurpose.ONLINE_OPENID4VP,
        expectedKeyId,
        expectedKey,
        clock.now,
        expectedActor,
    )
}

private fun refusalReason(block: () -> Unit): Refusal {
    try {
        block()
    } catch (refused: RequestRefused) {
        return refused.reason
    }
    throw AssertionError("expected request refusal")
}

private fun testFullSelectionAdmitsExactlyFourActorLeaves() {
    val selection = AccessSelection.SYNTHETIC_FULL_V1
    requireThat(selection.onlineActors.map { it.actorId } == FULL_ACTOR_IDS) {
        "FULL selection admits exactly the four declared actors, got ${selection.onlineActors.map { it.actorId }}"
    }
    requireThat(AccessSelection.SYNTHETIC_E2E_V1.onlineActors == listOf(E2E_ONLINE_ACTOR)) {
        "the parent selection keeps its single verifier-request signer"
    }
    requireThat(selection.onlineActors.none { it.keyId == E2E_ONLINE_ACTOR.keyId })
    val issuedDigests = mutableSetOf<String>()
    selection.onlineActors.forEach { actor ->
        val harness = FullActorHarness(actor)
        val issued = harness.ca.issue(harness.request())
        requireValid(harness.validate(issued))
        requireThat(issued.reference.leafKeyId.startsWith("${actor.keyId}."))
        requireThat(issued.reference.subjectCn == "$RUN_ID:${actor.rpId}")
        requireThat(issuedDigests.add(independentSha256(issued.der())))
        val fields = parsedActorBindingFields(certificate(issued.der()))
        requireThat(fields == listOf(actor.actorId, actor.purpose, actor.namespace, actor.domain)) {
            "signed actor binding is $fields"
        }
        println("PASS-ACTOR ${actor.actorId} ${actor.keyId} ${actor.namespace} ${actor.domain}")
    }
    requireThat(issuedDigests.size == FULL_ACTOR_IDS.size)
}

private fun testFullActorSeparationRefusalsAtTheAdapterBoundary() {
    val actorA = requireNotNull(AccessSelection.SYNTHETIC_FULL_V1.actor("RP-SYN-DEMO-MEMBERSHIP-A"))
    val actorB = requireNotNull(AccessSelection.SYNTHETIC_FULL_V1.actor("RP-SYN-DEMO-MEMBERSHIP-B"))
    val harnessA = FullActorHarness(actorA)
    val harnessB = FullActorHarness(actorB)

    val unknown = actorA.copy(actorId = "RP-SYN-UNKNOWN", keyId = "unknown-request-signer")
    val unknownPair = p256()
    requireThat(
        refusalReason {
            harnessA.ca.issue(
                harnessA.request(
                    keyBinding = OnlineLeafKeyBinding(
                        "${unknown.keyId}.${independentSha256(unknownPair.public.encoded)}",
                        unknownPair.public.encoded,
                        unknown,
                    ),
                ),
            )
        } == Refusal.UNKNOWN_ACTOR,
    ) { "unknown actor must be refused" }

    val e2ePair = p256()
    val e2eKey = OnlineLeafKeyBinding(
        "${E2E_ONLINE_ACTOR.keyId}.${independentSha256(e2ePair.public.encoded)}",
        e2ePair.public.encoded,
    )
    requireThat(refusalReason { harnessA.ca.issue(harnessA.request(keyBinding = e2eKey)) } == Refusal.UNKNOWN_ACTOR) {
        "the E2E signer must be refused on a FULL actor"
    }

    // The parent branch equally refuses a FULL actor: the selection is not widened at runtime.
    val e2eOnlyCa = SyntheticRpAccessCa(horizon(), FixtureCaBroker(), MutableClock())
    requireThat(
        refusalReason {
            e2eOnlyCa.issue(
                IssueRequest(
                    "e2e-request-0001",
                    CANON.profileId,
                    RUN_ID,
                    harnessA.binding(),
                    AccessPurpose.ONLINE_OPENID4VP,
                    harnessA.key,
                    NOW,
                    TEARDOWN,
                    actorA.domain,
                ),
            )
        } == Refusal.UNKNOWN_ACTOR,
    ) { "a FULL actor must be refused on the parent selection" }

    requireThat(
        refusalReason { harnessA.ca.issue(harnessA.request(rpBinding = harnessA.binding(rpId = actorB.rpId))) } ==
            Refusal.WRONG_ACTOR_RP_RECORD,
    ) { "another actor's RP registry record must be refused" }
    requireThat(
        refusalReason { harnessA.ca.issue(harnessA.request(actorDomain = actorB.domain + ".other")) } ==
            Refusal.WRONG_ACTOR_DOMAIN,
    ) { "a wrong registered authority must be refused" }

    val issuedA = harnessA.ca.issue(harnessA.request())
    requireValid(harnessA.validate(issuedA))
    // F-07: Same-actor renewal with same key succeeds, while another actor reusing the same SPKI is refused.
    val renewedA = harnessA.ca.issue(harnessA.request(requestId = "full-request-0002-renew"))
    requireValid(harnessA.validate(renewedA))
    val actorBReusingKeyA = OnlineLeafKeyBinding(
        "${actorB.keyId}.${independentSha256(harnessA.key.publicKeySpki)}",
        harnessA.key.publicKeySpki,
        actorB,
    )
    requireThat(
        refusalReason {
            harnessA.ca.issue(
                IssueRequest(
                    "full-request-cross-actor-key-reuse",
                    FULL_PROFILE_ID,
                    RUN_ID,
                    harnessB.binding(),
                    AccessPurpose.ONLINE_OPENID4VP,
                    actorBReusingKeyA,
                    NOW,
                    TEARDOWN,
                    actorB.domain,
                ),
            )
        } == Refusal.CROSS_CHANNEL_KEY_REUSE,
    ) { "distinct FULL actor reusing another actor's SPKI must be refused" }

    // F-07: FULL CA public key cannot be issued as an actor leaf.
    val fullCaSpki = certificate(harnessA.ca.rootCertificate.der()).publicKey.encoded
    requireThat(
        refusalReason {
            harnessA.ca.issue(
                harnessA.request(
                    requestId = "full-request-ca-key-as-leaf",
                    keyBinding = OnlineLeafKeyBinding(
                        "${actorA.keyId}.${independentSha256(fullCaSpki)}",
                        fullCaSpki,
                        actorA,
                    ),
                ),
            )
        } == Refusal.WRONG_KEY_BINDING,
    ) { "FULL CA public key as leaf must be refused" }

    requireFinding(harnessA.validate(issuedA, expectedActor = actorB), "WRONG_ACTOR")
    requireFinding(harnessA.validate(issuedA, expectedActor = actorA.copy(purpose = "OTHER_PURPOSE")), "WRONG_PURPOSE")
    requireFinding(harnessA.validate(issuedA, expectedActor = actorA.copy(namespace = "other-namespace")), "WRONG_NAMESPACE")
    requireFinding(harnessA.validate(issuedA, expectedActor = actorA.copy(domain = "other.rp.bg-open-wallet.test")), "WRONG_DOMAIN")
    requireFinding(harnessA.validate(issuedA, expectedActor = null), "WRONG_ACTOR")

    val issuedB = harnessB.ca.issue(harnessB.request())
    requireFinding(
        harnessA.validate(
            issuedA,
            validator = harnessA.validator(published = setOf(independentSha256(issuedB.der()))),
        ),
        "UNPUBLISHED_CHAIN",
    )
    requireValid(
        harnessA.validate(
            issuedA,
            validator = harnessA.validator(published = setOf(independentSha256(issuedA.der()))),
        ),
    )
    println("PROOF FULL actor, key, purpose, namespace, domain, chain and publication refusals are independent")
}

private fun testE2eSingleSignerBranchIsUnchangedUnderTheFullDelta() {
    val harness = typedBrokerHarness()
    val issued = harness.ca.issue(request(harness))
    requireValid(validate(harness, issued))
    requireThat(harness.ca.horizon.selection == AccessSelection.SYNTHETIC_E2E_V1)
    requireThat(harness.ca.horizon.profileId == CANON.profileId)
    requireThat(issued.reference.leafKeyId.startsWith("${CANON.onlineKeyId}."))
    // The parent leaf carries exactly one application-critical binding: the FULL
    // actor extension is absent, so the E2E certificate profile is unchanged.
    requireThat(certificate(issued.der()).getExtensionValue(ACTOR_BINDING_EXTENSION_OID) == null) {
        "the E2E leaf must not gain the FULL actor extension"
    }
    requireThat(parsedBindingFields(certificate(issued.der())).size == 11)
    val readerIssued = harness.ca.issue(
        request(harness, requestId = "reader-0001", rpBinding = binding(CANON.proximity), purpose = AccessPurpose.PROXIMITY_READER_AUTH, keyBinding = harness.readerKey),
    )
    requireValid(validate(harness, readerIssued))
    requireThat(certificate(readerIssued.der()).getExtensionValue(ACTOR_BINDING_EXTENSION_OID) == null)
    println("PROOF the E2E-selected single verifier-request-signer branch and its fixtures are unchanged")
}

private fun parsedActorBindingFields(certificate: X509Certificate): List<String> {
    val outer = ASN1OctetString.getInstance(certificate.getExtensionValue(ACTOR_BINDING_EXTENSION_OID))
    return ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(outer.octets)).map { element ->
        DERUTF8String.getInstance(element).string
    }
}

private data class TestCase(val name: String, val suite: String, val body: () -> Unit)

private val TESTS = listOf(
    TestCase("typed-broker-rfc5280-distinct-bindings", "unit", ::testTypedBrokerIssuanceUsesRfc5280StructuresAndDistinctBindings),
    TestCase("leaf-four-step-refusals", "unit", ::testLeafProfilePropertiesHaveIndependentFourStepRefusals),
    TestCase("canonical-leaf-profile-gaps-four-step", "unit", ::testCanonicalLeafProfileGapsHaveIndependentFourStepRefusals),
    TestCase("canonical-key-ownership-map", "unit", ::testEveryCanonicalKeyHasExactlyOneNamedOwner),
    TestCase("binding-purpose-key-expiry-four-step", "unit", ::testBindingPurposeKeyAndExpiryHaveIndependentFourStepRefusals),
    TestCase("root-pin-four-step", "unit", ::testRootPinHasIndependentFourStepRefusal),
    TestCase("foreign-root-trust-order", "unit", ::testForeignRootsArePinnedBeforeBindingDecode),
    TestCase("crl-four-step-refusals", "unit", ::testCrlSignatureProfileFreshnessAndStatusHaveIndependentFourStepRefusals),
    TestCase("presenter-decode-typed-refusals", "unit", ::testPresenterSuppliedDecodeFailuresReturnTypedRefusals),
    TestCase("crl-rollback-four-step", "unit", ::testCrlRollbackHasIndependentFourStepRefusal),
    TestCase("issuance-idempotency-replay", "docker-contract", ::testIssuanceIsIdempotentAndConflictingReplayRefuses),
    TestCase("revocation-publication", "docker-contract", ::testRevocationPublishesImmediatelyAndLocalValidationRefuses),
    TestCase("issuance-failure-atomicity", "docker-contract", ::testIssuanceSigningFailureLeavesNoStateAndRetrySucceeds),
    TestCase("revocation-failure-atomicity", "docker-contract", ::testRevocationSigningFailureLeavesNoStateAndRetryPublishes),
    TestCase("validator-crl-head-atomicity", "unit", ::testRejectedValidationDoesNotAdvanceCrlRollbackState),
    TestCase("stale-crl-no-presentation-call", "docker-contract", ::testStaleCrlRefusesWithoutPresentationNetworkCall),
    TestCase("cross-profile-run-replay", "docker-contract", ::testCrossProfileRunAndChannelReplayRefuse),
    TestCase("real-ca-route-absence", "docker-contract", ::testRealCaAttemptIsRefusedWithNoRouteOrFallback),
    TestCase("root-run-lifetime", "docker-contract", ::testRootLifetimeAndSingleKeyVersionAreRunCapped),
    TestCase("certificate-bound-projection-relabel", "docker-contract", ::testRelabelledReferenceCannotChangeCertificateProjectionOrChannel),
    TestCase("cross-run-root-refusal", "docker-contract", ::testCrossRunRootIsRejectedEvenWhenInstalledAsExpectedRoot),
    TestCase("overlong-issuance-refusal", "docker-contract", ::testOverlongIssuanceIsRefusedInsteadOfTruncated),
    TestCase("full-actor-leaf-admission", "docker-contract", ::testFullSelectionAdmitsExactlyFourActorLeaves),
    TestCase("full-actor-separation-refusals", "docker-contract", ::testFullActorSeparationRefusalsAtTheAdapterBoundary),
    TestCase("e2e-single-signer-branch-unchanged", "docker-contract", ::testE2eSingleSignerBranchIsUnchangedUnderTheFullDelta),
    TestCase("control-matrix-closure", "unit", ::testControlMatrixClosesOverExecutableRefusalTests),
)

fun main(arguments: Array<String>) {
    val selected = when {
        arguments.size == 2 && arguments[0] == "--test" -> TESTS.filter { it.name == arguments[1] }
        arguments.size == 2 && arguments[0] == "--suite" -> TESTS.filter { it.suite == arguments[1] }
        arguments.isEmpty() -> TESTS
        else -> error("usage: [--test NAME | --suite NAME]")
    }
    requireThat(selected.isNotEmpty()) { "no matching tests" }
    selected.forEach { test ->
        test.body()
        println("PASS ${test.name}")
    }
}

private fun p256(): KeyPair = ec("secp256r1")

private fun ec(curve: String): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec(curve))
    generateKeyPair()
}

private fun certificate(der: ByteArray): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

private fun crl(der: ByteArray): X509CRL =
    CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL

private data class ParsedLeafBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val channel: String,
    val leafKeyId: String,
    val binding: RpBinding,
)

private data class ParsedRootBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
)

private fun bindingExtensionOid(certificate: X509Certificate): String {
    val profileOids = certificate.criticalExtensionOIDs.orEmpty() -
        setOf(Extension.basicConstraints.id, Extension.keyUsage.id)
    requireThat(profileOids.size == 1) { "expected exactly one application-critical certificate binding" }
    return profileOids.single()
}

private fun parsedBindingFields(certificate: X509Certificate): List<String> {
    val outer = ASN1OctetString.getInstance(certificate.getExtensionValue(bindingExtensionOid(certificate)))
    return ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(outer.octets)).map { element ->
        DERUTF8String.getInstance(element).string
    }
}

private fun parsedLeafBinding(certificate: X509Certificate): ParsedLeafBinding {
    val fields = parsedBindingFields(certificate)
    requireThat(fields.size == 11) { "unexpected signed leaf-binding field count" }
    return ParsedLeafBinding(
        fields[0],
        fields[1],
        fields[2],
        fields[3],
        fields[4],
        RpBinding(fields[5], fields[6], fields[7], fields[8], fields[9], fields[10]),
    )
}

private fun parsedRootBinding(certificate: X509Certificate): ParsedRootBinding {
    val fields = parsedBindingFields(certificate)
    requireThat(fields.size == 5) { "unexpected signed root-binding field count" }
    return ParsedRootBinding(fields[0], fields[1], fields[2], Instant.parse(fields[3]), Instant.parse(fields[4]))
}

private fun parsedCommonName(certificate: X509Certificate): String? =
    X500Name.getInstance(certificate.subjectX500Principal.encoded)
        .getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)
        .singleOrNull()?.first?.value?.toString()

private fun canonicalCrlDistributionPoint(runId: String): String =
    CANON.crlDistributionPointTemplate.replace("{run_id}", runId)

private fun crlNumber(parsed: X509CRL): BigInteger {
    val outer = ASN1OctetString.getInstance(parsed.getExtensionValue(Extension.cRLNumber.id))
    return CRLNumber.getInstance(ASN1Primitive.fromByteArray(outer.octets)).crlNumber
}

private fun independentSha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }

private fun rootSki(root: X509Certificate): ByteArray {
    val outer = ASN1OctetString.getInstance(root.getExtensionValue(Extension.subjectKeyIdentifier.id))
    return SubjectKeyIdentifier.getInstance(ASN1Primitive.fromByteArray(outer.octets)).keyIdentifier
}

private fun akiBytes(certificate: X509Certificate): ByteArray {
    val outer = ASN1OctetString.getInstance(certificate.getExtensionValue(Extension.authorityKeyIdentifier.id))
    return AuthorityKeyIdentifier.getInstance(ASN1Primitive.fromByteArray(outer.octets)).keyIdentifierOctets
}

private fun skiBytes(certificate: X509Certificate): ByteArray {
    val outer = ASN1OctetString.getInstance(certificate.getExtensionValue(Extension.subjectKeyIdentifier.id))
    return SubjectKeyIdentifier.getInstance(ASN1Primitive.fromByteArray(outer.octets)).keyIdentifier
}
