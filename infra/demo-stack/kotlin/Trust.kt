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
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit

private class TrustSigner(override val logicalKeyId: String, val pair: KeyPair) : ProjectionSigner {
    override val keyVersionId = kid(logicalKeyId, pair.public)
    override fun publicKeySpki() = pair.public.encoded
    override fun signP1363(signingInput: ByteArray) = sign(pair, signingInput)
}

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

    fun history(vararg rows: ObjectNode): ArrayNode = json.createArrayNode().also { array ->
        rows.sortedWith(compareBy({ it["logical_key_id"].asString() }, { it["activation_sequence"].asLong() })).forEach(array::add)
    }
    fun keyRow(signer: TrustSigner, state: String, sequence: Int, validFrom: Instant, validUntil: Instant,
               signingFrom: Instant, signingUntil: Instant, artifacts: List<String>): ObjectNode {
        val ec = signer.pair.public as ECPublicKey
        return json.createObjectNode().put("logical_key_id", signer.logicalKeyId).put("key_version_id", signer.keyVersionId)
            .set("artifact_ids", json.createArrayNode().also { array -> artifacts.sorted().forEach(array::add) })
            .put("purpose", "DEMO_${signer.logicalKeyId.uppercase().replace('-', '_')}").put("algorithm", "ES256")
            .set("public_jwk", json.createObjectNode().put("kty", "EC").put("crv", "P-256")
                .put("x", b64(coordinate(ec.w.affineX))).put("y", b64(coordinate(ec.w.affineY))))
            .put("spki_sha256", digest(ec.encoded)).put("certificate_der_sha256", "NONE")
            .put("valid_from", validFrom.toString()).put("valid_until", validUntil.toString())
            .put("signing_not_before", signingFrom.toString()).put("signing_not_after", signingUntil.toString())
            .put("state", state).put("activation_sequence", sequence)
    }
    val roots = json.createArrayNode()
    profile.activeTrustDomainIds.forEachIndexed { index, domain ->
        val key = p256()
        val ca = certificate("Demo $domain", "Demo $domain", key, key, 100L + index, true)
        val label = "${domain.lowercase()}-root"
        roots.add(json.createObjectNode().put("trust_domain_id", domain).put("root_artifact_id", "ROOT_$domain")
            .put("root_logical_key_id", label).put("root_key_version_id", "$label.v1")
            .put("root_der_sha256", digest(ca.encoded)).put("root_spki_sha256", digest(key.public.encoded))
            .set("purposes", json.createArrayNode().add("VERIFY_$domain")).put("status", "CURRENT")
            .put("valid_from", start.toString()).put("valid_until", archive.toString()))
    }
    val bootstrapFrom = start.minusSeconds(600)
    val timeRow = keyRow(time, "CURRENT", 1, start, archive, start, archive, listOf(profile.trustedTime.artifactId, profile.refreshArtifactId))
    val timeGenesis = ProjectionCodec(profile, profile.trustedTime, listOf(time)).sign(
        json.createObjectNode().put("profile_id", profile.profileId).put("run_id", run).put("sequence", 0)
            .put("issued_at", start.toString()).put("expires_at", start.plusSeconds(86_400).toString())
            .put("previous_digest", profile.emptyChainValue), time,
    )
    val genesis = json.createObjectNode()
    profile.genesisDigestFields.forEach { field ->
        genesis.put(field, if (field == profile.trustedTime.artifactId) digest(timeGenesis.bytes()) else digest("$run:$field".toByteArray()))
    }
    val bootstrapPayload = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId)
        .put("execution_overlay", profile.executionOverlay).put("run_id", run)
        .put("generated_at", start.minusSeconds(300).toString()).put("run_start", start.toString()).put("expires_at", end.toString())
        .put("bootstrap_signer_spki_sha256", digest(bootstrap.publicKeySpki()))
        .put("initial_trust_projection_signer_key_version_id", active.keyVersionId)
        .set("trust_roots", roots).set("key_history", history(
            keyRow(bootstrap, "CURRENT", 1, bootstrapFrom, end, bootstrapFrom, end, listOf(profile.bootstrapArtifactId)),
            keyRow(active, "CURRENT", 1, start, end, start, end, listOf(profile.projection.artifactId)), timeRow,
        )).set("initial_monotonic_chain_genesis_digests", genesis)
    val compact = jws(mapOf("alg" to profile.jwsAlgorithm, "kid" to bootstrap.keyVersionId, "typ" to profile.bootstrapTyp),
        bootstrapPayload, bootstrap.pair)
    val verified = BootstrapVerifier(profile).verify(compact.toByteArray(Charsets.US_ASCII),
        digest(bootstrap.publicKeySpki()), bootstrap.pair.public)
    val decision = json.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", run)
        .put("bootstrap_digest", verified.compactDigest).set("trust_domains", roots)
        .set("key_history", history(
            keyRow(bootstrap, "RETIRED_VALIDATION_ONLY", 1, bootstrapFrom, end, bootstrapFrom,
                start.minusSeconds(299), listOf(profile.bootstrapArtifactId)),
            keyRow(active, "CURRENT", 1, start, end, start, rotation, listOf(profile.projection.artifactId)),
            keyRow(successor, "NEXT", 2, start, end, rotation, end, listOf(profile.projection.artifactId)), timeRow,
        )).put("final_teardown_publication", "NONE")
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
