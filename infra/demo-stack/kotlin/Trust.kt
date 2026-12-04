package bg.openwallet.demostack

import bg.openwallet.trustpublication.BootstrapVerifier
import bg.openwallet.trustpublication.CanonicalTrustProfile
import bg.openwallet.trustpublication.InMemoryChainPersistence
import bg.openwallet.trustpublication.ProjectionCodec
import bg.openwallet.trustpublication.PersistedChain
import bg.openwallet.trustpublication.ProjectionNamespace
import bg.openwallet.trustpublication.ProjectionSigner
import bg.openwallet.trustpublication.TrustPublicationApplication
import bg.openwallet.trustpublication.TrustRuntimeInputs
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.support.GenericApplicationContext
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit

private class TrustSigner(override val logicalKeyId: String, val pair: KeyPair) : ProjectionSigner {
    override val keyVersionId = kid(logicalKeyId, pair.public)
    override fun publicKeySpki() = pair.public.encoded
    override fun signP1363(signingInput: ByteArray) = sign(pair, signingInput)
}

private fun optionalKeyPair(label: String): KeyPair? =
    if (Files.isRegularFile(material.resolve("$label.key")) && Files.isRegularFile(material.resolve("$label.pub"))) {
        keyPair(label)
    } else null

private fun optionalPublicKey(label: String): PublicKey? =
    if (Files.isRegularFile(material.resolve("$label.pub"))) publicKey(label) else null

private fun optionalCertificate(path: Path): X509Certificate? =
    if (Files.isRegularFile(path)) {
        Files.newInputStream(path).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    } else null

private fun ed25519KeyPair(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

private data class DemoLeafTemplate(
    val artifactId: String,
    val logicalKeyId: String,
    val purpose: String,
    val extraArtifactIds: List<String> = emptyList(),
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
            DemoLeafTemplate("STATUS_PID_TOKEN_STATUS_LIST_JWT", "pid-status-signer", "VERIFY_PID_STATUS_LIST_JWT",
                listOf("STATUS_PID_PAIR_SNAPSHOT")),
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

internal fun trust() {
    val profile = CanonicalTrustProfile.load()
    val start = now.minusSeconds(5)
    val end = start.plusSeconds(2 * 86_400)
    val archive = end.plusSeconds(31 * 86_400L)
    val rotation = start.plusSeconds(profile.rotationHours * 3600)
    val bootstrap = TrustSigner(profile.bootstrapLogicalKeyId, p256())
    val active = TrustSigner(profile.projection.logicalKeyId, keyPair("trust-projection"))
    val successor = TrustSigner(profile.projection.logicalKeyId, p256())
    val time = TrustSigner(profile.trustedTime.logicalKeyId, keyPair("trusted-time"))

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
        artifacts: List<String>,
        purpose: String = "DEMO_${logicalKeyId.uppercase().replace('-', '_')}",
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
        artifacts: List<String>,
        purpose: String = "DEMO_${signer.logicalKeyId.uppercase().replace('-', '_')}",
        certificateDerSha256: String = "NONE",
    ): ObjectNode = keyRowForPublic(
        signer.logicalKeyId, signer.pair.public, state, sequence,
        validFrom, validUntil, signingFrom, signingUntil, artifacts, purpose, certificateDerSha256,
    )

    val sharedRootMaterial = mapOf(
        "SYNTHETIC_DEVICE_SIGNING" to optionalKeyPair("device-root"),
    )
    val sharedRootCerts = mapOf(
        "WIA_KA" to optionalCertificate(material.resolve("demo-wallet-root.der")),
        "TOKEN_STATUS_LISTS" to optionalCertificate(material.resolve("demo-wallet-status-root.der")),
        "PID_MDOC" to optionalCertificate(material.resolve("pid-iaca.der")),
        "TRANSPORT_TLS" to optionalCertificate(Path.of("/run/tls/root-ca.pem")),
    )
    val sharedLeafCerts = mapOf(
        "wp-wia-signer" to optionalCertificate(material.resolve("wp-wia-signer.der")),
        "wp-ka-signer" to optionalCertificate(material.resolve("wp-ka-signer.der")),
        "wia-status-signer" to optionalCertificate(material.resolve("wia-status-signer.der")),
        "ka-status-signer" to optionalCertificate(material.resolve("ka-status-signer.der")),
    )
    val sharedLeafSigners = mapOf(
        "pid-status-signer" to (optionalKeyPair("demo-pid-status") ?: p256()),
    )
    val rpProjectionPair = optionalKeyPair("rp-projection-signer") ?: p256()
    val rpProjectionSigner = TrustSigner("rp-projection-signer", rpProjectionPair)
    val pidStatusSigner = TrustSigner("pid-status-signer", sharedLeafSigners.getValue("pid-status-signer"))

    val roots = json.createArrayNode()
    val trustDomains = json.createArrayNode()
    val staticRootRows = mutableListOf<ObjectNode>()
    val staticLeafRows = mutableListOf<ObjectNode>()
    var leafSerial = 200L
    demoDomainTemplates.forEachIndexed { index, template ->
        val mountedCert = sharedRootCerts[template.trustDomainId]
        val mountedKey = sharedRootMaterial[template.trustDomainId]
        val rootKey = mountedKey ?: p256()
        val rootCa = when {
            mountedCert != null -> mountedCert
            template.trustDomainId == "SYNTHETIC_DEVICE_SIGNING" -> demoDeviceSigningRootCertificate(rootKey, start, archive)
            else -> certificate("Demo ${template.trustDomainId}", "Demo ${template.trustDomainId}", rootKey, rootKey,
                100L + index, true, validFrom = start, validUntil = archive)
        }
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
            artifacts = listOf(template.rootArtifactId),
            purpose = template.purposes.first(),
            certificateDerSha256 = rootDerDigest,
        )
        val domainRow = rootRow.deepCopy()
        val leafRecords = domainRow.putArray("leaf_records")
        template.leaves.forEach { leaf ->
            val mountedLeafCert = sharedLeafCerts[leaf.logicalKeyId]
            val leafPair = sharedLeafSigners[leaf.logicalKeyId] ?: p256()
            val leafCert = mountedLeafCert ?: certificate("Demo ${leaf.logicalKeyId}", "Demo ${template.trustDomainId}",
                leafPair, rootKey, leafSerial++, false, validFrom = start, validUntil = archive)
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
                signingUntil = minOf(end, leafValidUntil),
                artifacts = listOf(leaf.artifactId) + leaf.extraArtifactIds,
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
    val bootstrapFrom = start.minusSeconds(600)
    val timeRow = keyRow(time, "CURRENT", 1, start, archive, start, archive, listOf(profile.trustedTime.artifactId, profile.refreshArtifactId))
    val rpProjectionRow = keyRow(rpProjectionSigner, "CURRENT", 1, start, archive, start, end, listOf("PROJECTION_RP_REGISTRY"))
    val coreAndStaticRows = staticRootRows + staticLeafRows + listOf(timeRow, rpProjectionRow)
    val coveredLogicalIds = coreAndStaticRows.map { it["logical_key_id"].asString() }.toSet() +
        setOf(profile.bootstrapLogicalKeyId, profile.projection.logicalKeyId)
    val extraCatalogueRows = profile.requiredKeyHistoryIds
        .filter { it !in coveredLogicalIds }
        .sorted()
        .map { logicalId ->
            val publicKey: PublicKey = when (logicalId) {
                "pid-sd-jwt-signer" -> optionalPublicKey("pid-sd-jwt") ?: p256().public
                "pid-activation-receipt-signer" -> optionalPublicKey("pid-receipt") ?: p256().public
                "release-manifest-signer" -> optionalPublicKey("release-manifest-signer") ?: p256().public
                "audit-dsse-signer" -> optionalPublicKey("audit-dsse-signer") ?: p256().public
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
                signingUntil = end,
                artifacts = listOf("DEMO_${logicalId.uppercase().replace('-', '_')}"),
            )
        }
    val timeGenesis = ProjectionCodec(profile, profile.trustedTime, listOf(time)).sign(
        json.createObjectNode().put("profile_id", profile.profileId).put("run_id", run).put("sequence", 0)
            .put("issued_at", start.toString()).put("expires_at", start.plusSeconds(86_400).toString())
            .put("previous_digest", profile.emptyChainValue), time,
    )
    val rpGenesisPayload = json.createObjectNode()
        .put("schema_version", 1)
        .put("profile_id", profile.profileId)
        .put("run_id", run)
        .set("records", json.createArrayNode())
    val rpGenesisEnvelope = json.createObjectNode()
        .put("profile_id", profile.profileId)
        .put("run_id", run)
        .put("sequence", 0)
        .put("issued_at", start.toString())
        .put("expires_at", start.plusSeconds(86_400).toString())
        .put("previous_digest", profile.emptyChainValue)
        .put("payload_digest", digest(canonical(rpGenesisPayload)))
        .set("payload", rpGenesisPayload)
    val rpGenesisCompact = jws(
        mapOf("alg" to profile.jwsAlgorithm, "kid" to rpProjectionSigner.keyVersionId,
            "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"),
        rpGenesisEnvelope,
        rpProjectionSigner.pair,
    )
    val pidGenesisEnvelope = json.createObjectNode()
        .put("profile_id", profile.profileId)
        .put("run_id", run)
        .put("sequence", 0)
        .put("issued_at", start.toString())
        .put("expires_at", start.plusSeconds(86_400).toString())
        .put("previous_digest", profile.emptyChainValue)
        .set("pid_mdoc_lists", json.createArrayNode())
        .set("pid_sd_jwt_vc_lists", json.createArrayNode())
    val pidGenesisCompact = jws(
        mapOf("alg" to profile.jwsAlgorithm, "kid" to pidStatusSigner.keyVersionId,
            "typ" to "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"),
        pidGenesisEnvelope,
        pidStatusSigner.pair,
    )
    val genesisDigests = mapOf(
        profile.trustedTime.artifactId to digest(timeGenesis.bytes()),
        "PROJECTION_RP_REGISTRY" to digest(rpGenesisCompact.toByteArray(Charsets.US_ASCII)),
        "STATUS_PID_PAIR_SNAPSHOT" to digest(pidGenesisCompact.toByteArray(Charsets.US_ASCII)),
    )
    val genesis = json.createObjectNode()
    profile.genesisDigestFields.forEach { field ->
        genesis.put(field, genesisDigests.getValue(field))
    }
    val sharedCatalogueRows = (coreAndStaticRows + extraCatalogueRows).map(ObjectNode::deepCopy)
    val bootstrapPayload = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId)
        .put("execution_overlay", profile.executionOverlay).put("run_id", run)
        .put("generated_at", start.minusSeconds(300).toString()).put("run_start", start.toString()).put("expires_at", end.toString())
        .put("bootstrap_signer_spki_sha256", digest(bootstrap.publicKeySpki()))
        .put("initial_trust_projection_signer_key_version_id", active.keyVersionId)
        .set("trust_roots", roots).set("key_history", history(listOf(
            keyRow(bootstrap, "CURRENT", 1, bootstrapFrom, end, bootstrapFrom, end, listOf(profile.bootstrapArtifactId)),
            keyRow(active, "CURRENT", 1, start, archive, start, end, listOf(profile.projection.artifactId)),
        ) + sharedCatalogueRows.map(ObjectNode::deepCopy))).set("initial_monotonic_chain_genesis_digests", genesis)
    val compact = jws(mapOf("alg" to profile.jwsAlgorithm, "kid" to bootstrap.keyVersionId, "typ" to profile.bootstrapTyp),
        bootstrapPayload, bootstrap.pair)
    val verified = BootstrapVerifier(profile).verify(compact.toByteArray(Charsets.US_ASCII),
        digest(bootstrap.publicKeySpki()), bootstrap.pair.public)
    val decision = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", run)
        .put("bootstrap_digest", verified.compactDigest).set("trust_domains", trustDomains)
        .set("key_history", history(listOf(
            keyRow(bootstrap, "RETIRED_VALIDATION_ONLY", 1, bootstrapFrom, end, bootstrapFrom,
                start.minusSeconds(299), listOf(profile.bootstrapArtifactId)),
            keyRow(active, "CURRENT", 1, start, archive, start, rotation, listOf(profile.projection.artifactId)),
            keyRow(successor, "NEXT", 2, start, archive, rotation, end, listOf(profile.projection.artifactId)),
        ) + sharedCatalogueRows.map(ObjectNode::deepCopy))).put("final_teardown_publication", "NONE")
    val timeStore = InMemoryChainPersistence()
    val namespace = ProjectionNamespace(profile.trustedTime.artifactId, profile.profileId, run)
    check(timeStore.compareAndSwap(namespace, null, null, PersistedChain(listOf(timeGenesis))))
    val publicationClock = object : Clock() {
        @Volatile var live = false
        override fun getZone() = clock.zone
        override fun withZone(zone: java.time.ZoneId) = clock.withZone(zone)
        override fun instant() = if (live) clock.instant().truncatedTo(ChronoUnit.SECONDS) else start
    }
    val inputs = TrustRuntimeInputs(verified, active, successor, time, decision, InMemoryChainPersistence(), timeStore, publicationClock)
    SpringApplicationBuilder(TrustPublicationApplication::class.java)
        .web(WebApplicationType.REACTIVE)
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { context ->
            context.beanFactory.registerSingleton("trustRuntimeInputs", inputs)
        }).run("--server.port=8443", "--server.ssl.enabled=true", "--server.ssl.enabled-protocols=TLSv1.3",
            "--server.forward-headers-strategy=none",
            "--bgow.trust.refresh.trusted-proxy-ip=${env("BGOW_TRUST_REFRESH_TRUSTED_PROXY_IP")}",
            "--spring.autoconfigure.exclude=org.springframework.boot.r2dbc.autoconfigure.R2dbcAutoConfiguration",
            "--server.ssl.key-store=/run/tls/workload.p12", "--server.ssl.key-store-type=PKCS12", "--server.ssl.key-store-password=")
    publicationClock.live = true
}
