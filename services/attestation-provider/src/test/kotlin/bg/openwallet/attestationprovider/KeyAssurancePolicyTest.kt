package bg.openwallet.attestationprovider

import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

internal fun runKeyAssurancePolicyTests() {
    testAttestationMetadataKeyAssurancePolicy()
    testAttestationServiceKeyAssurancePolicy()
    testMembershipProofsKeyAssurancePolicy()
}

private fun policyEcKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

private fun ensureBc() {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
}

private fun policyDetachedSignature(key: KeyPair, digest: String): ExactBytes {
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    signer.initSign(key.private)
    signer.update(digest.toByteArray(StandardCharsets.US_ASCII))
    val raw = signer.sign()
    val order = P256_SPEC.order
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    val normalized = if (s <= order.shiftRight(1)) raw else {
        val lowS = order.subtract(s).toByteArray().let { bytes ->
            when {
                bytes.size == 32 -> bytes
                bytes.size == 33 && bytes[0] == 0.toByte() -> bytes.copyOfRange(1, 33)
                bytes.size < 32 -> ByteArray(32 - bytes.size) + bytes
                else -> error("signature scalar overflow")
            }
        }
        raw.copyOfRange(0, 32) + lowS
    }
    return ExactBytes(normalized)
}

private fun policyAssociationDigest(value: StatusAssociation): String {
    val refs = JSON.createArrayNode()
    value.references.forEach {
        refs.add(
            JSON.createObjectNode()
                .put("credential_ordinal", it.ordinal)
                .put("credential_valid_until", it.validUntil.epochSecond)
                .put("list_uri", it.uri)
                .put("status_index", it.index),
        )
    }
    val node = JSON.createObjectNode()
        .put("association_id", value.associationId)
        .put("created_at", value.createdAt.epochSecond)
        .put("expires_at", value.expiresAt.epochSecond)
        .put("wia_status_exp", value.wia.expiresAt.epochSecond)
        .put("wia_status_index", value.wia.index)
        .put("wia_status_uri", value.wia.uri)
        .put("ka_status_exp", value.ka.expiresAt.epochSecond)
        .put("ka_status_index", value.ka.index)
        .put("ka_status_uri", value.ka.uri)
        .put("profile_id", value.profileId)
        .put("run_id", value.runId)
        .set("proof_of_age_status_references", refs)
    return sha256Hex(Jcs.encode(node))
}

private fun policyStatusCommitDigest(associationDigest: String, receipt: String): String =
    sha256Hex(
        Jcs.encode(
            JSON.createObjectNode()
                .put("association_sha256", associationDigest)
                .put("retirement_authorization_receipt", receipt),
        ),
    )

private fun policyTargetKeySetDigest(keys: List<PublicJwk>): String {
    val rows = JSON.createArrayNode()
    keys.forEachIndexed { ordinal, key ->
        rows.add(
            JSON.createObjectNode()
                .put("credential_ordinal", ordinal)
                .put("rfc7638_jkt", key.thumbprint()),
        )
    }
    return sha256Hex(
        Jcs.encode(
            JSON.createObjectNode()
                .put("domain", CanonicalAttestationProfile.targetKeySetDomain)
                .set("keys", rows),
        ),
    )
}

private class PolicyTestFixture(
    minimumKeyAssurance: AttestationKeyAssurance?,
) : AutoCloseable {
    val now: Instant = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock: Clock = Clock.fixed(now, ZoneOffset.UTC)
    val runId: String = B64.encodeToString(ByteArray(16) { (it + 7).toByte() })
    val teardown: Instant = now.plusSeconds(10L * 86_400)
    val grantKey: KeyPair = policyEcKey()
    val accessTokenKey: KeyPair = policyEcKey()
    val statusKey: KeyPair = policyEcKey()
    val pidTerminalKey: KeyPair = policyEcKey()
    val walletTerminalKey: KeyPair = policyEcKey()
    val walletRootKey: KeyPair = policyEcKey()
    val kaLeafKey: KeyPair = policyEcKey()
    val kaLeafCert: X509Certificate
    val tempDir: Path = Files.createTempDirectory("bgow-key-assurance-policy-")
    val service: AttestationService

    private var counter = 0
    private val rng = SecureRandom()

    init {
        ensureBc()
        val rootName = X500Name("CN=BGOW Key Assurance Policy Root")
        val kaName = X500Name("CN=BGOW Key Assurance Policy KA Signer")
        kaLeafCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
            JcaX509v3CertificateBuilder(
                rootName, BigInteger.valueOf(501),
                Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(30L * 86_400)),
                kaName, kaLeafKey.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(walletRootKey.private)),
        )
        val mdocMaterial = buildDocumentSignerMaterial()
        val statusPort = object : StatusLifecycleCounterpart {
            private var allocs = 0
            override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus =
                UpstreamStatus("https://status.bg-open-wallet.test/wia/v1/$runId/list-1", 5, teardown.plusSeconds(31L * 86_400))
            override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> {
                allocs++
                val uri = "https://status.bg-open-wallet.test/poa/v1/$runId/list-$allocs"
                return (0 until count).map { ordinal -> StatusReference(ordinal, uri, allocs * 100 + ordinal, validUntil) }
            }
            override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String =
                if (prior == null) "NONE" else "receipt-${prior.generationId}"
            override fun commitAssociation(
                association: StatusAssociation,
                prior: RetirementCommand?,
                preparedRetirementReceipt: String,
            ): StatusCommitEvidence {
                val digest = policyStatusCommitDigest(policyAssociationDigest(association), preparedRetirementReceipt)
                return StatusCommitEvidence(digest, now, policyDetachedSignature(statusKey, digest), preparedRetirementReceipt)
            }
            override fun retire(command: RetirementCommand): RetirementEvidence =
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
        val statePath = tempDir.resolve("state.jcs")
        service = if (minimumKeyAssurance == null) {
            AttestationService(
                runId, clock, teardown,
                grantKey.public, accessTokenKey.public, walletRootKey.public,
                statusKey.public, pidTerminalKey.public, walletTerminalKey.public,
                ProofOfAgeMdocIssuer(mdocMaterial, clock),
                AttestationStateStore(statePath, clock),
                statusPort, UnavailableEpochTerminalizer, rng,
                admittedKaSignerSpkiSha256 = setOf(sha256Hex(kaLeafKey.public.encoded)),
                upstreamStatusResolver = UpstreamStatusResolver { _, _, _, at -> at },
            )
        } else {
            AttestationService(
                runId, clock, teardown,
                grantKey.public, accessTokenKey.public, walletRootKey.public,
                statusKey.public, pidTerminalKey.public, walletTerminalKey.public,
                ProofOfAgeMdocIssuer(mdocMaterial, clock),
                AttestationStateStore(statePath, clock),
                statusPort, UnavailableEpochTerminalizer, rng,
                admittedKaSignerSpkiSha256 = setOf(sha256Hex(kaLeafKey.public.encoded)),
                upstreamStatusResolver = UpstreamStatusResolver { _, _, _, at -> at },
                minimumKeyAssurance = minimumKeyAssurance,
            )
        }
    }

    private fun buildDocumentSignerMaterial(): DocumentSignerMaterial {
        val activation = now.minusSeconds(5 * 3600 + 37)
        val iacaKey = policyEcKey()
        val signerKey = policyEcKey()
        val trustProjectionKey = policyEcKey()
        val iacaName = X500Name("CN=BGOW Policy PoA IACA")
        val signerName = X500Name("CN=BGOW Policy PoA DS")
        val extensions = JcaX509ExtensionUtils()
        val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
            JcaX509v3CertificateBuilder(
                iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
                Date.from(activation.plusSeconds(31L * 86_400)), iacaName, iacaKey.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(0))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
                addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(iacaKey.public))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
        )
        val signer = JcaX509CertificateConverter().setProvider("BC").getCertificate(
            JcaX509v3CertificateBuilder(
                iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
                Date.from(activation.plusSeconds(20L * 86_400)), signerName, signerKey.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(signerKey.public))
                addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
        )
        val crlBuilder = X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
            setNextUpdate(Date.from(now.plusSeconds(23 * 3600)))
            addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
        }
        val crl = CertificateFactory.getInstance("X.509").generateCRL(
            crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private))
                .encoded.inputStream(),
        ) as X509CRL
        val keyVersionId = deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, signerKey.public)
        val keyHistoryRow = JSON.createObjectNode()
            .put("activation_sequence", 1)
            .set("artifact_ids", JSON.createArrayNode().add("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"))
            .put("algorithm", "ES256")
            .put("certificate_der_sha256", sha256Hex(signer.encoded))
            .put("key_version_id", keyVersionId)
            .put("logical_key_id", CanonicalAttestationProfile.signerLogicalKeyId)
            .put("purpose", "PROOF_OF_AGE_MDOC_ISSUER_AUTH")
            .set("public_jwk", PublicJwk.fromKey(signerKey.public).node())
            .put("signing_not_after", teardown.toString())
            .put("signing_not_before", activation.toString())
            .put("spki_sha256", sha256Hex(signerKey.public.encoded))
            .put("state", "CURRENT")
            .put("valid_from", signer.notBefore.toInstant().toString())
            .put("valid_until", signer.notAfter.toInstant().toString())
        val projectionPayload = JSON.createObjectNode()
            .put("bootstrap_digest", "0".repeat(64))
            .put("final_teardown_publication", "NONE")
            .set("key_history", JSON.createArrayNode().add(keyHistoryRow))
            .put("profile_id", CanonicalAttestationProfile.profileId)
            .put("run_id", runId)
            .put("schema_version", 1)
            .set("trust_domains", JSON.createArrayNode())
        val projectionClaims = JSON.createObjectNode()
            .put("expires_at", teardown.toString())
            .put("issued_at", now.toString())
            .set("payload", projectionPayload)
            .put("payload_digest", sha256Hex(Jcs.encode(projectionPayload)))
            .put("previous_digest", "0".repeat(64))
            .put("profile_id", CanonicalAttestationProfile.profileId)
            .put("run_id", runId)
            .put("sequence", 1)
        val projection = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.trustProjectionKeyId, trustProjectionKey.public))
                .put("typ", CanonicalAttestationProfile.trustProjectionType),
            projectionClaims,
            trustProjectionKey,
        )
        return DocumentSignerMaterial(
            keyVersionId, teardown, signerKey, signer.encoded, iaca.encoded, crl.encoded,
            projection, trustProjectionKey.public, runId,
        )
    }

    fun issueWithAssurance(
        keyStorage: List<String>,
        userAuthentication: List<String> = keyStorage,
    ): IssuanceResult {
        val nonceResponse = service.nonce(BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, rng))
        val nonce = JSON.readTree(BgowPad.decode(nonceResponse, CanonicalAttestationProfile.nonceResponseBytes))["c_nonce"].asString()
        val keys = List(CanonicalAttestationProfile.batchSize) { policyEcKey() }
        val attestedKeys = keys.map { PublicJwk.fromKey(it.public) }
        val keyStorageArray = JSON.createArrayNode().also { arr -> keyStorage.forEach(arr::add) }
        val userAuthArray = JSON.createArrayNode().also { arr -> userAuthentication.forEach(arr::add) }
        val kaStatus = JSON.createObjectNode()
            .put("exp", teardown.plusSeconds(31L * 86_400).epochSecond)
            .set(
                "status",
                JSON.createObjectNode().set(
                    "status_list",
                    JSON.createObjectNode()
                        .put("idx", 11)
                        .put("uri", "https://status.bg-open-wallet.test/ka/v1/$runId/list-1"),
                ),
            )
        val ka = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("typ", CanonicalAttestationProfile.kaType)
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(kaLeafCert.encoded))),
            JSON.createObjectNode()
                .set("attested_keys", JSON.createArrayNode().also { arr -> attestedKeys.forEach { arr.add(it.node()) } })
                .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                .put("exp", now.plusSeconds(900).epochSecond)
                .put("iat", now.epochSecond)
                .set("key_storage", keyStorageArray)
                .set("key_storage_status", kaStatus)
                .put("nonce", nonce)
                .set("user_authentication", userAuthArray),
            kaLeafKey,
        )
        val proof = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .set("jwk", attestedKeys.first().node())
                .put("key_attestation", ka)
                .put("typ", CanonicalAttestationProfile.proofType),
            JSON.createObjectNode()
                .put("aud", CanonicalAttestationProfile.issuer)
                .put("iat", now.epochSecond)
                .put("nonce", nonce),
            keys.first(),
        )
        counter++
        val wiaDigest = sha256Hex("policy-test-wia-$counter".toByteArray(StandardCharsets.US_ASCII))
        val dpopKey = policyEcKey()
        val accessToken = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenKey.public))
                .put("typ", CanonicalAttestationProfile.accessTokenType),
            JSON.createObjectNode()
                .set("aud", JSON.createArrayNode().also { arr -> CanonicalAttestationProfile.accessTokenAudience.forEach(arr::add) })
                .set("cnf", JSON.createObjectNode().put("jkt", PublicJwk.fromKey(dpopKey.public).thumbprint()))
                .put("epoch_id", "policy-epoch-$counter")
                .put("exp", minOf(now.plusSeconds(900), teardown).epochSecond)
                .put("iat", now.epochSecond)
                .put("iss", CanonicalAttestationProfile.pidIssuer)
                .put("jti", randomB64(16, rng))
                .put("profile_id", CanonicalAttestationProfile.profileId)
                .put("run_id", runId)
                .put("scope", CanonicalAttestationProfile.accessTokenScope),
            accessTokenKey,
        )
        val reference = randomB64(16, rng)
        val grant = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.grantKeyId, grantKey.public))
                .put("typ", CanonicalAttestationProfile.grantType),
            JSON.createObjectNode()
                .put("aud", "SVC-ATTEST")
                .put("derivation_reference", reference)
                .put("domain", CanonicalAttestationProfile.grantDomain)
                .put("exp", now.plusSeconds(300).epochSecond)
                .put("iat", now.epochSecond)
                .put("iss", CanonicalAttestationProfile.pidIssuer)
                .put("issuance_request_id", randomB64(16, rng))
                .put("jti", poaGrantTokenBinding(accessToken, reference))
                .put("ka_sha256", sha256Hex(ka.toByteArray(StandardCharsets.US_ASCII)))
                .put("ordered_target_key_set_sha256", policyTargetKeySetDigest(attestedKeys))
                .put("predicate", "age_over_18")
                .put("profile_id", CanonicalAttestationProfile.profileId)
                .put("run_id", runId)
                .put("value", true)
                .put("wia_sha256", wiaDigest),
            grantKey,
        )
        val dpop = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .set("jwk", PublicJwk.fromKey(dpopKey.public).node())
                .put("typ", "dpop+jwt"),
            JSON.createObjectNode()
                .put("ath", sha256B64(accessToken))
                .put("htm", "POST")
                .put("htu", service.credentialEndpoint())
                .put("iat", now.epochSecond)
                .put("jti", randomB64(16, rng)),
            dpopKey,
        )
        val body = Jcs.encode(
            JSON.createObjectNode()
                .put("credential_configuration_id", CanonicalAttestationProfile.configurationId)
                .put("proof_of_age_derivation_grant", grant)
                .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof))),
        )
        val padded = BgowPad.encode(body, CanonicalAttestationProfile.credentialRequestBytes, rng)
        return service.credential(CredentialRequest(runId, service.credentialEndpoint(), accessToken, dpop, padded))
    }

    override fun close() {
        Files.walk(tempDir).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testAttestationMetadataKeyAssurancePolicy() {
    fun assertMetadataLevels(policy: AttestationKeyAssurance?, expected: List<String>) {
        PolicyTestFixture(policy).use { fixture ->
            val metadata = JSON.readTree(fixture.service.metadata().bytes())
            val proofTypes = metadata["credential_configurations_supported"][CanonicalAttestationProfile.configurationId]["proof_types_supported"]
            for (proofType in listOf("attestation", "jwt")) {
                val required = proofTypes[proofType]["key_attestations_required"]
                val keyStorage = (0 until required["key_storage"].size()).map { required["key_storage"][it].asString() }
                val userAuth = (0 until required["user_authentication"].size()).map { required["user_authentication"][it].asString() }
                check(keyStorage == expected) { "expected key_storage=$expected for $policy ($proofType), got $keyStorage" }
                check(userAuth == expected) { "expected user_authentication=$expected for $policy ($proofType), got $userAuth" }
            }
        }
    }

    assertMetadataLevels(null, listOf("iso_18045_high"))
    assertMetadataLevels(AttestationKeyAssurance.HIGH, listOf("iso_18045_high"))
    assertMetadataLevels(AttestationKeyAssurance.MODERATE, listOf("iso_18045_moderate", "iso_18045_high"))
    assertMetadataLevels(
        AttestationKeyAssurance.ENHANCED_BASIC,
        listOf("iso_18045_enhanced-basic", "iso_18045_moderate", "iso_18045_high"),
    )
    assertMetadataLevels(
        AttestationKeyAssurance.BASIC,
        listOf("iso_18045_basic", "iso_18045_enhanced-basic", "iso_18045_moderate", "iso_18045_high"),
    )
}

private fun testAttestationServiceKeyAssurancePolicy() {
    fun expectWrongBody(block: () -> Unit) {
        val failure = runCatching(block).exceptionOrNull()
        check(failure is ProtocolFailure && failure.reason == FailureReason.WRONG_BODY) {
            "expected ProtocolFailure(WRONG_BODY), got $failure"
        }
    }

    // Production StrongBox / Secure Enclave policy (MODERATE): accepts moderate & high, rejects lower/unknown/malformed.
    PolicyTestFixture(AttestationKeyAssurance.MODERATE).use { fixture ->
        val moderateResult = fixture.issueWithAssurance(listOf("iso_18045_moderate"))
        check(!moderateResult.replay && moderateResult.response.bytes().size == CanonicalAttestationProfile.credentialResponseBytes)
        val highResult = fixture.issueWithAssurance(listOf("iso_18045_high"))
        check(!highResult.replay && highResult.response.bytes().size == CanonicalAttestationProfile.credentialResponseBytes)
        val mixedAccepted = fixture.issueWithAssurance(listOf("iso_18045_high"), listOf("iso_18045_moderate"))
        check(!mixedAccepted.replay)

        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_enhanced-basic")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_basic")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("unknown")) }
        expectWrongBody { fixture.issueWithAssurance(emptyList()) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_moderate", "iso_18045_high")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_moderate"), listOf("iso_18045_enhanced-basic")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_basic"), listOf("iso_18045_high")) }
    }

    // Default HIGH policy: accepts ONLY iso_18045_high, rejects moderate.
    PolicyTestFixture(null).use { fixture ->
        val highResult = fixture.issueWithAssurance(listOf("iso_18045_high"))
        check(!highResult.replay)
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_moderate")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_enhanced-basic")) }
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_basic")) }
    }

    // TEE policy (ENHANCED_BASIC): accepts enhanced-basic, rejects basic.
    PolicyTestFixture(AttestationKeyAssurance.ENHANCED_BASIC).use { fixture ->
        val teeResult = fixture.issueWithAssurance(listOf("iso_18045_enhanced-basic"))
        check(!teeResult.replay)
        expectWrongBody { fixture.issueWithAssurance(listOf("iso_18045_basic")) }
    }
}

private fun testMembershipProofsKeyAssurancePolicy() {
    ensureBc()
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val teardown = now.plusSeconds(10L * 86_400)
    val runId = B64.encodeToString(ByteArray(16) { (it + 19).toByte() })
    val authKey = policyEcKey()
    val walletRoot = policyEcKey()
    val wiaSigner = policyEcKey()
    val kaSigner = policyEcKey()
    val dpopKey = policyEcKey()
    val rng = SecureRandom()

    fun issueLeaf(serial: Long, cn: String, key: KeyPair): ByteArray =
        JcaX509v3CertificateBuilder(
            X500Name("CN=BGOW Membership Policy Root"),
            BigInteger.valueOf(serial),
            Date.from(now.minusSeconds(3600)),
            Date.from(teardown),
            X500Name("CN=$cn"),
            key.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(walletRoot.private)).encoded

    val wiaCertDer = issueLeaf(1L, "BGOW Membership WIA", wiaSigner)
    val kaCertDer = issueLeaf(2L, "BGOW Membership KA", kaSigner)
    val signers = MembershipAttestationSigners(listOf(wiaSigner.public.encoded), listOf(kaSigner.public.encoded))
    val walletStatus = MembershipWalletStatus { _, _, _ -> }

    val defaultHighProofs = MembershipProofs(
        "https://auth.membership.bg-open-wallet.test", authKey.public, walletRoot.public,
        signers, walletStatus, runId, teardown,
    )
    val moderateProofs = MembershipProofs(
        "https://auth.membership.bg-open-wallet.test", authKey.public, walletRoot.public,
        signers, walletStatus, runId, teardown, AttestationKeyAssurance.MODERATE,
    )
    val enhancedBasicProofs = MembershipProofs(
        "https://auth.membership.bg-open-wallet.test", authKey.public, walletRoot.public,
        signers, walletStatus, runId, teardown, AttestationKeyAssurance.ENHANCED_BASIC,
    )

    fun bindWith(
        verifier: MembershipProofs,
        keyStorage: List<String>,
        userAuthentication: List<String> = keyStorage,
    ): MembershipBinding {
        val nonce = randomB64(32, rng)
        val walletJwk = PublicJwk.fromKey(dpopKey.public)
        val holderKey = policyEcKey()
        val holderJwk = PublicJwk.fromKey(holderKey.public)
        fun statusRef(template: String) = JSON.createObjectNode()
            .put("exp", teardown.epochSecond)
            .set(
                "status",
                JSON.createObjectNode().set(
                    "status_list",
                    JSON.createObjectNode()
                        .put("uri", template.replace("{run_id}", runId).replace("{list_id}", "a".repeat(22)))
                        .put("idx", 3),
                ),
            )
        val wia = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("typ", "oauth-client-attestation+jwt")
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(wiaCertDer))),
            JSON.createObjectNode()
                .set("cnf", JSON.createObjectNode().set("jwk", walletJwk.node()))
                .put("exp", now.plusSeconds(900).epochSecond)
                .set("client_status", statusRef(CanonicalAttestationProfile.wiaStatusUriTemplate)),
            wiaSigner,
        )
        val ka = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("typ", "key-attestation+jwt")
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(kaCertDer))),
            JSON.createObjectNode()
                .set("attested_keys", JSON.createArrayNode().add(holderJwk.node()))
                .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                .put("iat", now.epochSecond)
                .put("exp", now.plusSeconds(900).epochSecond)
                .put("nonce", nonce)
                .set("key_storage", JSON.createArrayNode().also { arr -> keyStorage.forEach(arr::add) })
                .set("user_authentication", JSON.createArrayNode().also { arr -> userAuthentication.forEach(arr::add) })
                .set("key_storage_status", statusRef(CanonicalAttestationProfile.kaStatusUriTemplate)),
            kaSigner,
        )
        val proof = Jose.sign(
            JSON.createObjectNode()
                .put("alg", "ES256")
                .put("typ", "openid4vci-proof+jwt")
                .put("key_attestation", ka)
                .set("jwk", holderJwk.node()),
            JSON.createObjectNode()
                .put("aud", MEMBERSHIP_ISSUER)
                .put("nonce", nonce)
                .put("iat", now.epochSecond),
            holderKey,
        )
        val token = MembershipToken(
            id = "token-id-0000000000001",
            offer = "offer-state-1",
            mode = MembershipMode.IMMEDIATE,
            trigger = null,
            expires = now.plusSeconds(900),
            dpopJkt = walletJwk.thumbprint(),
            wiaDigest = sha256Hex(wia.toByteArray(StandardCharsets.US_ASCII)),
            kaDigests = listOf(sha256Hex(ka.toByteArray(StandardCharsets.US_ASCII))),
            snapshotReference = "0".repeat(64),
        )
        return verifier.binding(wia, listOf(proof), token, now)
    }

    fun expectInvalidProof(block: () -> Unit) {
        val failure = runCatching(block).exceptionOrNull()
        check(failure is MembershipRefusal && failure.reason == MembershipFailure.INVALID_PROOF) {
            "expected MembershipRefusal(INVALID_PROOF), got $failure"
        }
    }

    // MODERATE policy: accepts moderate & high, rejects enhanced-basic, basic, unknown, empty, multi-element.
    check(bindWith(moderateProofs, listOf("iso_18045_moderate")).keys.size == 1)
    check(bindWith(moderateProofs, listOf("iso_18045_high")).keys.size == 1)
    check(bindWith(moderateProofs, listOf("iso_18045_high"), listOf("iso_18045_moderate")).keys.size == 1)
    expectInvalidProof { bindWith(moderateProofs, listOf("iso_18045_enhanced-basic")) }
    expectInvalidProof { bindWith(moderateProofs, listOf("iso_18045_basic")) }
    expectInvalidProof { bindWith(moderateProofs, listOf("unknown")) }
    expectInvalidProof { bindWith(moderateProofs, emptyList()) }
    expectInvalidProof { bindWith(moderateProofs, listOf("iso_18045_moderate", "iso_18045_high")) }
    expectInvalidProof { bindWith(moderateProofs, listOf("iso_18045_moderate"), listOf("iso_18045_basic")) }

    // Default HIGH policy: accepts high, rejects moderate and basic.
    check(bindWith(defaultHighProofs, listOf("iso_18045_high")).keys.size == 1)
    expectInvalidProof { bindWith(defaultHighProofs, listOf("iso_18045_moderate")) }
    expectInvalidProof { bindWith(defaultHighProofs, listOf("iso_18045_basic")) }

    // ENHANCED_BASIC policy: accepts enhanced-basic, rejects basic.
    check(bindWith(enhancedBasicProofs, listOf("iso_18045_enhanced-basic")).keys.size == 1)
    expectInvalidProof { bindWith(enhancedBasicProofs, listOf("iso_18045_basic")) }
}
