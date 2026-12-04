package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.decodeBase64Url
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.trustpublication.BootstrapVerifier
import bg.openwallet.trustpublication.CanonicalTrustProfile
import bg.openwallet.trustpublication.FileChainPersistence
import bg.openwallet.trustpublication.FinalStatusPublicationSource
import bg.openwallet.trustpublication.PersistedChain
import bg.openwallet.trustpublication.ProjectionCodec
import bg.openwallet.trustpublication.ProjectionNamespace
import bg.openwallet.trustpublication.ProjectionSigner
import bg.openwallet.trustpublication.RefusalCode
import bg.openwallet.trustpublication.RuntimeFinalStatusPublicationSource
import bg.openwallet.trustpublication.TrustProjectionService
import bg.openwallet.trustpublication.TrustPublicationApplication
import bg.openwallet.trustpublication.TrustRefusal
import bg.openwallet.trustpublication.TrustRuntimeInputs
import bg.openwallet.trustpublication.TrustedTimeAnchorService
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.support.GenericApplicationContext
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

private class TrustSigner(override val logicalKeyId: String, val pair: KeyPair) : ProjectionSigner {
    override val keyVersionId = kid(logicalKeyId, pair.public)
    override fun publicKeySpki() = pair.public.encoded
    override fun signP1363(signingInput: ByteArray) = sign(pair, signingInput)
}

private fun optionalPublicKey(materialDir: Path, label: String): PublicKey? =
    if (Files.isRegularFile(materialDir.resolve("$label.pub"))) {
        KeyFactory.getInstance("EC").generatePublic(
            X509EncodedKeySpec(Files.readAllBytes(materialDir.resolve("$label.pub"))),
        )
    } else null

private fun requiredKeyPair(materialDir: Path, label: String): KeyPair = KeyPair(
    KeyFactory.getInstance("EC").generatePublic(
        X509EncodedKeySpec(Files.readAllBytes(materialDir.resolve("$label.pub"))),
    ),
    KeyFactory.getInstance("EC").generatePrivate(
        PKCS8EncodedKeySpec(Files.readAllBytes(materialDir.resolve("$label.key"))),
    ),
)

private fun optionalCertificate(path: Path): X509Certificate? =
    if (Files.isRegularFile(path)) {
        Files.newInputStream(path).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    } else null

private fun certificateForPublic(
    subject: String,
    issuer: String,
    subjectPublic: PublicKey,
    signer: KeyPair,
    serial: Long,
    ca: Boolean,
    validFrom: Instant,
    validUntil: Instant,
): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(
        X500Name("CN=$issuer"), BigInteger.valueOf(serial), Date.from(validFrom),
        Date.from(validUntil), X500Name("CN=$subject"), subjectPublic,
    ).addExtension(Extension.basicConstraints, true, if (ca) BasicConstraints(0) else BasicConstraints(false))
        .addExtension(Extension.keyUsage, true, KeyUsage(
            if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature,
        ))
    return JcaX509CertificateConverter().getCertificate(
        builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private)),
    )
}

private fun ed25519KeyPair(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

private data class DemoLeafTemplate(
    val artifactId: String,
    val logicalKeyId: String,
    val purpose: String,
)

private data class DemoDomainTemplate(
    val trustDomainId: String,
    val rootArtifactId: String,
    val rootLogicalKeyId: String,
    val purposes: List<String>,
    val leaves: List<DemoLeafTemplate>,
)

private val demoDomainTemplates = listOf(
    DemoDomainTemplate(
        "PID_MDOC", "ROOT_PID_MDOC_IACA_CERTIFICATE", "pid-mdoc-iaca",
        listOf("VERIFY_PID_MDOC_ISSUER_AUTH"),
        listOf(DemoLeafTemplate("CREDENTIAL_PID_MDOC_ISSUER_AUTH", "pid-mdoc-document-signer", "VERIFY_PID_MDOC_ISSUER_AUTH")),
    ),
    DemoDomainTemplate(
        "PID_SD_JWT", "ROOT_PID_SD_JWT_CA_CERTIFICATE", "pid-jwt-root-ca",
        listOf("VERIFY_PID_SD_JWT_VC"),
        listOf(DemoLeafTemplate("CREDENTIAL_PID_SD_JWT_VC", "pid-sd-jwt-signer", "VERIFY_PID_SD_JWT_VC")),
    ),
    DemoDomainTemplate(
        "PROOF_OF_AGE_MDOC", "ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE", "poa-mdoc-iaca",
        listOf("VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH"),
        listOf(DemoLeafTemplate("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH", "poa-mdoc-document-signer", "VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH")),
    ),
    DemoDomainTemplate(
        "RP_ACCESS", "ROOT_RP_ACCESS_CA_CERTIFICATE", "rp-access-ca",
        listOf("VERIFY_PROXIMITY_READERAUTH_ACCESS_CERTIFICATE", "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE"),
        listOf(DemoLeafTemplate("CONTROL_REMOTE_VERIFIER_JAR_REQUEST", "verifier-request-signer", "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE")),
    ),
    DemoDomainTemplate(
        "SPIFFE_WORKLOAD", "ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE", "spire-upstream-ca",
        listOf("VERIFY_SPIFFE_X509_SVID"),
        emptyList(),
    ),
    DemoDomainTemplate(
        "SYNTHETIC_DEVICE_SIGNING", "ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE", "device-signing-ca",
        listOf("VERIFY_SYNTHETIC_DEVICE_SIGNING_CERTIFICATE"),
        emptyList(),
    ),
    DemoDomainTemplate(
        "TOKEN_STATUS_LISTS", "ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE", "status-root-ca",
        listOf("VERIFY_KA_STATUS_LIST_JWT", "VERIFY_PID_STATUS_LIST_JWT", "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT", "VERIFY_WIA_STATUS_LIST_JWT"),
        listOf(
            DemoLeafTemplate("STATUS_KA_TOKEN_STATUS_LIST_JWT", "ka-status-signer", "VERIFY_KA_STATUS_LIST_JWT"),
            DemoLeafTemplate("STATUS_PID_TOKEN_STATUS_LIST_JWT", "pid-status-signer", "VERIFY_PID_STATUS_LIST_JWT"),
            DemoLeafTemplate("STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT", "poa-status-signer", "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT"),
            DemoLeafTemplate("STATUS_WIA_TOKEN_STATUS_LIST_JWT", "wia-status-signer", "VERIFY_WIA_STATUS_LIST_JWT"),
        ),
    ),
    DemoDomainTemplate(
        "TRANSPORT_TLS", "ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE", "transport-tls-root-ca",
        listOf("VERIFY_SYNTHETIC_HTTPS_SERVER"),
        listOf(DemoLeafTemplate("CREDENTIAL_SYNTHETIC_TRANSPORT_TLS_EDGE_CERTIFICATE", "transport-tls-edge-signer", "VERIFY_SYNTHETIC_HTTPS_SERVER")),
    ),
    DemoDomainTemplate(
        "WIA_KA", "ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE", "wp-wua-root-ca",
        listOf("VERIFY_KA_JWT", "VERIFY_WIA_JWT"),
        listOf(
            DemoLeafTemplate("CREDENTIAL_KA_JWT", "wp-ka-signer", "VERIFY_KA_JWT"),
            DemoLeafTemplate("CREDENTIAL_WIA_JWT", "wp-wia-signer", "VERIFY_WIA_JWT"),
        ),
    ),
)

private fun loadAndVerifyRpGenesis(
    genesisPath: Path,
    chainPath: Path,
    rpPublicKey: PublicKey,
    runId: String,
    profileId: String,
    expectedRunStart: Instant,
): ByteArray {
    val compact = when {
        Files.isRegularFile(genesisPath) -> Files.readString(genesisPath).trim()
        Files.isRegularFile(chainPath) -> {
            val arr = json.readTree(Files.readAllBytes(chainPath))
            check(arr.isArray && arr.size() > 0) { "staged RP projection chain is empty" }
            arr[0].asString().trim()
        }
        else -> error("missing staged RP projection genesis at $genesisPath or $chainPath")
    }
    val parts = compact.split('.')
    require(parts.size == 3) { "invalid RP genesis compact JWS" }
    val header = parseJson(decodeBase64Url(parts[0]))
    require(header["alg"] == "ES256" &&
        header["typ"] == "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws" &&
        header["kid"] == kid("rp-projection-signer", rpPublicKey)) {
        "RP genesis header mismatch"
    }
    val signature = decodeBase64Url(parts[2])
    require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(rpPublicKey)
        update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        verify(signature)
    }) { "RP genesis signature verification failed" }
    val claims = parseJson(decodeBase64Url(parts[1]))
    require(claims["profile_id"] == profileId && claims["run_id"] == runId &&
        jsonInteger(claims["sequence"]) == 0L && claims["previous_digest"] == "0".repeat(64)) {
        "RP genesis payload does not match run"
    }
    val issuedAt = Instant.parse(claims["issued_at"] as String)
    require(issuedAt == expectedRunStart.truncatedTo(ChronoUnit.SECONDS)) {
        "RP genesis issued_at=$issuedAt does not match run_start=${expectedRunStart.truncatedTo(ChronoUnit.SECONDS)}"
    }
    return compact.toByteArray(Charsets.US_ASCII)
}

private fun loadAndVerifyPidGenesis(
    genesisPath: Path,
    pidPublicKey: PublicKey,
    runId: String,
    profileId: String,
    expectedRunStart: Instant,
): ByteArray {
    check(Files.isRegularFile(genesisPath)) { "missing staged PID status snapshot genesis at $genesisPath" }
    val compact = Files.readString(genesisPath).trim()
    verifyPidSnapshotGenesis(compact, pidPublicKey, runId, profileId, expectedRunStart)
    return compact.toByteArray(Charsets.US_ASCII)
}

internal fun prepareDemoTrustRuntime(
    profile: CanonicalTrustProfile,
    runId: String,
    stateDir: Path,
    materialDir: Path = material,
    tlsRootCertPath: Path = Path.of("/run/tls/root-ca.pem"),
    deviceRootCertPath: Path = demoDeviceSigningRootCertPath,
    rpGenesisPath: Path = rpProjectionGenesisPath,
    rpChainPath: Path = rpProjectionPath,
    pidGenesisPath: Path = pidSnapshotGenesisPath,
    runtimeClock: Clock = clock,
    initialStartLeadSeconds: Long = 3L,
    waitForInitialSecond: Boolean = true,
    environment: Map<String, String> = System.getenv(),
    finalStatusSource: FinalStatusPublicationSource? = null,
    awaitRunStart: ((Instant) -> Unit)? = null,
): TrustRuntimeInputs {
    Files.createDirectories(stateDir)
    val stateFile = stateDir.resolve("run-bootstrap.json")
    val projectionStore = FileChainPersistence(stateDir.resolve("projection.chain"))
    val timeStore = FileChainPersistence(stateDir.resolve("time.chain"))
    val active = TrustSigner(profile.projection.logicalKeyId, requiredKeyPair(materialDir, "trust-projection"))
    val time = TrustSigner(profile.trustedTime.logicalKeyId, requiredKeyPair(materialDir, "trusted-time"))
    val projectionNs = ProjectionNamespace(profile.projection.artifactId, profile.profileId, runId)
    val timeNs = ProjectionNamespace(profile.trustedTime.artifactId, profile.profileId, runId)

    val (verified, successor, decision) = if (Files.isRegularFile(stateFile)) {
        val saved = json.readTree(Files.readAllBytes(stateFile)) as ObjectNode
        check(saved.field("run_id") == runId && saved.field("profile_id") == profile.profileId) {
            "persisted demo trust state belongs to a different run"
        }
        val bootstrapCompact = saved.field("bootstrap_compact_jws").toByteArray(Charsets.US_ASCII)
        val bootstrapSpki = Base64.getDecoder().decode(saved.field("bootstrap_signer_spki_b64"))
        val bootstrapPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bootstrapSpki))
        val verifiedBootstrap = BootstrapVerifier(profile).verify(bootstrapCompact, digest(bootstrapSpki), bootstrapPub)
        val successorPub = KeyFactory.getInstance("EC").generatePublic(
            X509EncodedKeySpec(Base64.getDecoder().decode(saved.field("successor_spki_b64"))),
        )
        val successorPriv = KeyFactory.getInstance("EC").generatePrivate(
            PKCS8EncodedKeySpec(Base64.getDecoder().decode(saved.field("successor_pkcs8_b64"))),
        )
        val loadedSuccessor = TrustSigner(profile.projection.logicalKeyId, KeyPair(successorPub, successorPriv))
        val loadedDecision = (saved["initial_decision"] as ObjectNode).deepCopy()
        Triple(verifiedBootstrap, loadedSuccessor, loadedDecision)
    } else {
        val deviceRootCert = optionalCertificate(deviceRootCertPath)
            ?: error("missing staged device-signing root certificate at $deviceRootCertPath")
        val rpPublicKey = optionalPublicKey(materialDir, "rp-projection-signer")
            ?: error("missing mounted rp-projection-signer.pub in $materialDir")
        val pidStatusPublicKey = optionalPublicKey(materialDir, "demo-pid-status")
            ?: error("missing mounted demo-pid-status.pub in $materialDir")

        val generatedAt = runtimeClock.instant().truncatedTo(ChronoUnit.SECONDS)
        val sharedHorizon = loadDemoRunHorizon(materialDir, runId, environment)
        val start = sharedHorizon?.runStart
            ?: generatedAt.plusSeconds(initialStartLeadSeconds)
        val end = sharedHorizon?.plannedTeardown
            ?: start.plusSeconds(2 * 86_400L)
        require(generatedAt.isBefore(start.minusSeconds(1))) {
            "bootstrap generated_at=$generatedAt must precede run_start=$start by at least 2 seconds without backdating"
        }
        require(Duration.between(generatedAt, start) <= Duration.ofMinutes(profile.preparationGapMinutes)) {
            "bootstrap preparation gap exceeds ${profile.preparationGapMinutes} minutes"
        }
        val retiredAt = generatedAt.plusSeconds(1)

        val rpGenesisBytes = loadAndVerifyRpGenesis(rpGenesisPath, rpChainPath, rpPublicKey, runId, profile.profileId, start)
        val pidGenesisBytes = loadAndVerifyPidGenesis(pidGenesisPath, pidStatusPublicKey, runId, profile.profileId, start)

        val archive = end.plusSeconds(31 * 86_400L)
        val rotation = start.plusSeconds(profile.rotationHours * 3600)
        val bootstrap = TrustSigner(profile.bootstrapLogicalKeyId, p256())
        val createdSuccessor = TrustSigner(profile.projection.logicalKeyId, p256())

        fun history(rows: List<ObjectNode>): ArrayNode = json.createArrayNode().also { array ->
            rows.sortedWith(compareBy({ it["logical_key_id"].asString() }, { it["activation_sequence"].asLong() })).forEach(array::add)
        }
        fun keyRowForPublic(
            logicalKeyId: String,
            publicKey: PublicKey,
            state: String,
            sequence: Int,
            validFrom: Instant,
            validUntil: Instant,
            signingFrom: Instant,
            signingUntil: Instant,
            artifacts: List<String> = profile.keyArtifactIds.getValue(logicalKeyId),
            purpose: String = profile.keyPurposes.getValue(logicalKeyId),
            certificateDerSha256: String = "NONE",
        ): ObjectNode {
            val isEd25519 = logicalKeyId in profile.ed25519KeyHistoryIds
            val jwk = if (isEd25519) {
                val spki = publicKey.encoded
                val rawX = spki.copyOfRange(spki.size - 32, spki.size)
                json.createObjectNode().put("kty", "OKP").put("crv", "Ed25519").put("x", b64(rawX))
            } else {
                val ec = publicKey as ECPublicKey
                json.createObjectNode().put("kty", "EC").put("crv", "P-256")
                    .put("x", b64(coordinate(ec.w.affineX))).put("y", b64(coordinate(ec.w.affineY)))
            }
            return json.createObjectNode()
                .put("logical_key_id", logicalKeyId)
                .put("key_version_id", kid(logicalKeyId, publicKey))
                .set("artifact_ids", json.createArrayNode().also { array -> artifacts.sorted().forEach(array::add) })
                .put("purpose", purpose)
                .put("algorithm", if (isEd25519) "ED25519" else "ES256")
                .set("public_jwk", jwk)
                .put("spki_sha256", digest(publicKey.encoded))
                .put("certificate_der_sha256", certificateDerSha256)
                .put("valid_from", validFrom.toString())
                .put("valid_until", validUntil.toString())
                .put("signing_not_before", signingFrom.toString())
                .put("signing_not_after", signingUntil.toString())
                .put("state", state)
                .put("activation_sequence", sequence)
        }
        fun keyRow(
            signer: TrustSigner,
            state: String,
            sequence: Int,
            validFrom: Instant,
            validUntil: Instant,
            signingFrom: Instant,
            signingUntil: Instant,
            artifacts: List<String> = profile.keyArtifactIds.getValue(signer.logicalKeyId),
            purpose: String = profile.keyPurposes.getValue(signer.logicalKeyId),
            certificateDerSha256: String = "NONE",
        ): ObjectNode = keyRowForPublic(
            signer.logicalKeyId, signer.pair.public, state, sequence,
            validFrom, validUntil, signingFrom, signingUntil, artifacts, purpose, certificateDerSha256,
        )

        val sharedRootCerts = mapOf(
            "SYNTHETIC_DEVICE_SIGNING" to deviceRootCert,
            "WIA_KA" to optionalCertificate(materialDir.resolve("demo-wallet-root.der")),
            "TOKEN_STATUS_LISTS" to optionalCertificate(materialDir.resolve("demo-wallet-status-root.der")),
            "PID_MDOC" to optionalCertificate(materialDir.resolve("pid-iaca.der")),
            "PID_SD_JWT" to optionalCertificate(materialDir.resolve("pid-sd-jwt-ca.der")),
            "TRANSPORT_TLS" to optionalCertificate(tlsRootCertPath),
        )
        val sharedLeafCerts = mapOf(
            "pid-mdoc-document-signer" to optionalCertificate(materialDir.resolve("pid-document-signer.der")),
            "pid-sd-jwt-signer" to optionalCertificate(materialDir.resolve("pid-sd-jwt.der")),
            "wp-wia-signer" to optionalCertificate(materialDir.resolve("wp-wia-signer.der")),
            "wp-ka-signer" to optionalCertificate(materialDir.resolve("wp-ka-signer.der")),
            "wia-status-signer" to optionalCertificate(materialDir.resolve("wia-status-signer.der")),
            "ka-status-signer" to optionalCertificate(materialDir.resolve("ka-status-signer.der")),
        )
        val sharedLeafPublicKeys: Map<String, PublicKey?> = mapOf(
            "pid-status-signer" to pidStatusPublicKey,
            "pid-sd-jwt-signer" to optionalPublicKey(materialDir, "pid-sd-jwt"),
        )

        val roots = json.createArrayNode()
        val trustDomains = json.createArrayNode()
        val staticRootRows = mutableListOf<ObjectNode>()
        val staticLeafRows = mutableListOf<ObjectNode>()
        var leafSerial = 200L
        demoDomainTemplates.forEachIndexed { index, template ->
            val mountedCert = sharedRootCerts[template.trustDomainId]
            val rootKey = p256()
            val rootCa = mountedCert ?: certificate(
                "Demo ${template.trustDomainId}", "Demo ${template.trustDomainId}", rootKey, rootKey,
                100L + index, true, validFrom = start, validUntil = archive,
            )
            val rootPublic = rootCa.publicKey
            val rootValidFrom = if (mountedCert != null) mountedCert.notBefore.toInstant().truncatedTo(ChronoUnit.SECONDS) else start
            val rootValidUntil = if (mountedCert != null) mountedCert.notAfter.toInstant().truncatedTo(ChronoUnit.SECONDS) else archive
            val rootDerDigest = digest(rootCa.encoded)
            val rootRow = json.createObjectNode().put("trust_domain_id", template.trustDomainId)
                .put("root_artifact_id", template.rootArtifactId)
                .put("root_logical_key_id", template.rootLogicalKeyId)
                .put("root_key_version_id", kid(template.rootLogicalKeyId, rootPublic))
                .put("root_der_sha256", rootDerDigest).put("root_spki_sha256", digest(rootPublic.encoded))
                .set("purposes", json.createArrayNode().also { array -> template.purposes.sorted().forEach(array::add) })
                .put("status", "CURRENT")
                .put("valid_from", rootValidFrom.toString()).put("valid_until", rootValidUntil.toString())
            roots.add(rootRow)
            staticRootRows += keyRowForPublic(
                logicalKeyId = template.rootLogicalKeyId,
                publicKey = rootPublic,
                state = "CURRENT",
                sequence = 1,
                validFrom = rootValidFrom,
                validUntil = rootValidUntil,
                signingFrom = rootValidFrom,
                signingUntil = rootValidUntil,
                artifacts = profile.keyArtifactIds.getValue(template.rootLogicalKeyId),
                purpose = template.purposes.first(),
                certificateDerSha256 = rootDerDigest,
            )
            val domainRow = rootRow.deepCopy()
            val leafRecords = domainRow.putArray("leaf_records")
            template.leaves.forEach { leaf ->
                val mountedLeafCert = sharedLeafCerts[leaf.logicalKeyId]
                if (mountedCert != null && mountedLeafCert == null &&
                    leaf.logicalKeyId in setOf("pid-mdoc-document-signer", "pid-sd-jwt-signer")
                ) {
                    error("missing staged leaf certificate for ${leaf.logicalKeyId} under mounted ${template.trustDomainId} root")
                }
                if (mountedLeafCert != null) {
                    mountedLeafCert.verify(rootPublic)
                }
                val leafPublicKey = mountedLeafCert?.publicKey ?: sharedLeafPublicKeys[leaf.logicalKeyId] ?: p256().public
                val leafCert = mountedLeafCert ?: certificateForPublic(
                    "Demo ${leaf.logicalKeyId}", "Demo ${template.trustDomainId}",
                    leafPublicKey, rootKey, leafSerial++, false, validFrom = start, validUntil = archive,
                )
                val leafPublic = leafCert.publicKey
                val leafValidFrom = if (mountedLeafCert != null) mountedLeafCert.notBefore.toInstant().truncatedTo(ChronoUnit.SECONDS) else start
                val leafValidUntil = if (mountedLeafCert != null) mountedLeafCert.notAfter.toInstant().truncatedTo(ChronoUnit.SECONDS) else archive
                val leafDerDigest = digest(leafCert.encoded)
                val leafSpkiDigest = digest(leafPublic.encoded)
                val leafKeyVersionId = kid(leaf.logicalKeyId, leafPublic)
                staticLeafRows += keyRowForPublic(
                    logicalKeyId = leaf.logicalKeyId,
                    publicKey = leafPublic,
                    state = "CURRENT",
                    sequence = 1,
                    validFrom = leafValidFrom,
                    validUntil = leafValidUntil,
                    signingFrom = leafValidFrom,
                    signingUntil = leafValidUntil,
                    artifacts = profile.keyArtifactIds.getValue(leaf.logicalKeyId),
                    purpose = leaf.purpose,
                    certificateDerSha256 = leafDerDigest,
                )
                leafRecords.addObject()
                    .put("artifact_id", leaf.artifactId)
                    .put("logical_key_id", leaf.logicalKeyId)
                    .put("key_version_id", leafKeyVersionId)
                    .put("leaf_der_sha256", leafDerDigest)
                    .put("leaf_spki_sha256", leafSpkiDigest)
                    .put("issuer_root_der_sha256", rootDerDigest)
                    .put("purpose", leaf.purpose)
                    .put("not_before", leafValidFrom.toString())
                    .put("not_after", leafValidUntil.toString())
                    .put("status", "CURRENT")
            }
            trustDomains.add(domainRow)
        }
        val timeRow = keyRow(time, "CURRENT", 1, start, archive, start, archive)
        val rpProjectionRow = keyRowForPublic("rp-projection-signer", rpPublicKey, "CURRENT", 1, start, archive, start, archive)
        val coreAndStaticRows = staticRootRows + staticLeafRows + listOf(timeRow, rpProjectionRow)
        val coveredLogicalIds = coreAndStaticRows.map { it["logical_key_id"].asString() }.toSet() +
            setOf(profile.bootstrapLogicalKeyId, profile.projection.logicalKeyId)
        val extraCatalogueRows = profile.requiredKeyHistoryIds
            .filter { it !in coveredLogicalIds }
            .sorted()
            .map { logicalId ->
                val publicKey: PublicKey = when (logicalId) {
                    "pid-activation-receipt-signer" -> optionalPublicKey(materialDir, "pid-receipt") ?: p256().public
                    "release-manifest-signer" -> optionalPublicKey(materialDir, "release-manifest-signer") ?: p256().public
                    "audit-dsse-signer" -> optionalPublicKey(materialDir, "audit-dsse-signer") ?: p256().public
                    in profile.ed25519KeyHistoryIds -> ed25519KeyPair().public
                    else -> p256().public
                }
                keyRowForPublic(
                    logicalKeyId = logicalId,
                    publicKey = publicKey,
                    state = "CURRENT",
                    sequence = 1,
                    validFrom = start,
                    validUntil = archive,
                    signingFrom = start,
                    signingUntil = archive,
                )
            }
        val timeGenesis = ProjectionCodec(profile, profile.trustedTime, listOf(time)).sign(
            json.createObjectNode().put("profile_id", profile.profileId).put("run_id", runId).put("sequence", 0)
                .put("issued_at", start.toString()).put("expires_at", start.plusSeconds(86_400).toString())
                .put("previous_digest", profile.emptyChainValue), time,
        )
        val genesisDigests = mapOf(
            profile.trustedTime.artifactId to digest(timeGenesis.bytes()),
            "PROJECTION_RP_REGISTRY" to digest(rpGenesisBytes),
            "STATUS_PID_PAIR_SNAPSHOT" to digest(pidGenesisBytes),
        )
        val genesis = json.createObjectNode()
        profile.genesisDigestFields.forEach { field ->
            genesis.put(field, genesisDigests.getValue(field))
        }
        val sharedCatalogueRows = (coreAndStaticRows + extraCatalogueRows).map(ObjectNode::deepCopy)
        val bootstrapPayload = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId)
            .put("execution_overlay", profile.executionOverlay).put("run_id", runId)
            .put("generated_at", generatedAt.toString()).put("run_start", start.toString()).put("expires_at", end.toString())
            .put("bootstrap_signer_spki_sha256", digest(bootstrap.publicKeySpki()))
            .put("initial_trust_projection_signer_key_version_id", active.keyVersionId)
            .set("trust_roots", roots).set("key_history", history(listOf(
                keyRow(bootstrap, "CURRENT", 1, generatedAt, end, generatedAt, end),
                keyRow(active, "CURRENT", 1, start, archive, start, archive),
            ) + sharedCatalogueRows.map(ObjectNode::deepCopy))).set("initial_monotonic_chain_genesis_digests", genesis)
        val compact = jws(mapOf("alg" to profile.jwsAlgorithm, "kid" to bootstrap.keyVersionId, "typ" to profile.bootstrapTyp),
            bootstrapPayload, bootstrap.pair)
        val verifiedBootstrap = BootstrapVerifier(profile).verify(
            compact.toByteArray(Charsets.US_ASCII),
            digest(bootstrap.publicKeySpki()),
            bootstrap.pair.public,
        )
        val createdDecision = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", runId)
            .put("bootstrap_digest", verifiedBootstrap.compactDigest).set("trust_domains", trustDomains)
            .set("key_history", history(listOf(
                keyRow(bootstrap, "RETIRED_VALIDATION_ONLY", 1, generatedAt, end, generatedAt, retiredAt),
                keyRow(active, "CURRENT", 1, start, archive, start, rotation),
                keyRow(createdSuccessor, "NEXT", 2, start, archive, rotation, end),
            ) + sharedCatalogueRows.map(ObjectNode::deepCopy))).put("final_teardown_publication", "NONE")

        if (timeStore.load(timeNs) == null) {
            check(timeStore.compareAndSwap(timeNs, null, null, PersistedChain(listOf(timeGenesis))))
        }
        val stateDoc = json.createObjectNode()
            .put("run_id", runId)
            .put("profile_id", profile.profileId)
            .put("bootstrap_compact_jws", compact)
            .put("bootstrap_signer_spki_b64", b64Std(bootstrap.publicKeySpki()))
            .put("successor_spki_b64", b64Std(createdSuccessor.pair.public.encoded))
            .put("successor_pkcs8_b64", b64Std(createdSuccessor.pair.private.encoded))
            .set("initial_decision", createdDecision)
        replaceProjection(stateFile, json.writeValueAsString(stateDoc), durable = true)
        Triple(verifiedBootstrap, createdSuccessor, createdDecision)
    }

    val resolvedFinalStatus = finalStatusSource
        ?: RuntimeFinalStatusPublicationSource.fromEnvironmentOrNull(profile, verified.context, environment)

    // Never backdate sequence 0: if the projection chain has not been initialized yet, wait only for
    // the exact run_start second and refuse cleanly if that second was already missed.
    if (projectionStore.load(projectionNs) == null) {
        val targetSecond = verified.context.runStart.epochSecond
        if (awaitRunStart != null) {
            awaitRunStart(verified.context.runStart)
        } else if (waitForInitialSecond) {
            while (runtimeClock.instant().epochSecond < targetSecond) {
                Thread.sleep(50)
            }
        }
        if (runtimeClock.instant().epochSecond != targetSecond) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val anchors = TrustedTimeAnchorService(
            profile, verified.context, time, timeStore, runtimeClock,
            verified.genesisDigests.getValue(profile.trustedTime.artifactId),
        )
        TrustProjectionService(
            profile, verified, active, successor, decision, projectionStore, runtimeClock,
            finalStatus = resolvedFinalStatus, anchors = anchors,
        )
    }

    return TrustRuntimeInputs(
        verified, active, successor, time, decision, projectionStore, timeStore, runtimeClock,
        finalStatus = resolvedFinalStatus,
    )
}

internal fun trust() {
    val profile = CanonicalTrustProfile.loadForEnvironment(System.getenv())
    val stateDir = Path.of(System.getenv("BGOW_TRUST_STATE_DIR")?.takeIf(String::isNotBlank) ?: "/run/trust-state")
    val inputs = prepareDemoTrustRuntime(profile, run, stateDir)
    SpringApplicationBuilder(TrustPublicationApplication::class.java)
        .web(WebApplicationType.REACTIVE)
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { context ->
            context.beanFactory.registerSingleton("trustRuntimeInputs", inputs)
        }).run("--server.port=8443", "--server.ssl.enabled=true", "--server.ssl.enabled-protocols=TLSv1.3",
            "--server.forward-headers-strategy=none",
            "--bgow.trust.refresh.trusted-proxy-ip=${env("BGOW_TRUST_REFRESH_TRUSTED_PROXY_IP")}",
            "--spring.autoconfigure.exclude=org.springframework.boot.r2dbc.autoconfigure.R2dbcAutoConfiguration",
            "--server.ssl.key-store=/run/tls/workload.p12", "--server.ssl.key-store-type=PKCS12", "--server.ssl.key-store-password=")
}
