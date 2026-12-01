package bg.openwallet.demostack

import bg.openwallet.attestationprovider.MembershipAttestationSigners
import bg.openwallet.attestationprovider.MembershipApplication
import bg.openwallet.attestationprovider.MembershipDeferredCryptography
import bg.openwallet.attestationprovider.MembershipIssuer
import bg.openwallet.attestationprovider.MembershipSealedState
import bg.openwallet.attestationprovider.MembershipSigning
import bg.openwallet.attestationprovider.MembershipStatusBinding
import bg.openwallet.statusservice.MembershipStatus
import bg.openwallet.statusservice.ProjectionSigner
import bg.openwallet.statusservice.TrustProjectionAuthority
import bg.openwallet.services.catalogue.CATALOGUE_NAMESPACE
import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueEnvelope
import bg.openwallet.services.catalogue.CataloguePublication
import bg.openwallet.services.catalogue.CatalogueReadApi
import bg.openwallet.services.catalogue.CatalogueVerifier
import bg.openwallet.services.catalogue.FULL_OVERLAY
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.MEMBERSHIP_PROFILE
import bg.openwallet.services.catalogue.MEMBERSHIP_VCT
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Path
import java.time.Duration
import java.security.SecureRandom
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private const val RULEBOOK = "urn:bg-open-wallet:synthetic:membership-rulebook:1"
private val standardPin = digest(RULEBOOK.toByteArray())
private const val RELEASE = "release-manifest-signer"
private const val MEMBER = "membership-credential-signer"

internal fun catalogueVerifier() = publicKey(RELEASE).let { key ->
    CatalogueVerifier(run, kid(RELEASE, key), key, setOf(RULEBOOK), setOf(standardPin))
}

internal fun catalogue() {
    val release = keyPair(RELEASE)
    val definition = canonical(mapOf(
        "membership" to mapOf("issuer" to MEMBERSHIP_ISSUER, "issuer_key_id" to kid(MEMBER, publicKey(MEMBER)),
            "profile_id" to MEMBERSHIP_PROFILE, "vct" to MEMBERSHIP_VCT, "schema" to MEMBERSHIP_VCT,
            "rulebook" to RULEBOOK, "standard_pin" to standardPin, "disclosure_claims" to listOf("member"),
            "modes" to listOf("IMMEDIATE", "DEFERRED", "BATCH", "USER_REISSUANCE", "ISSUER_REISSUANCE",
                "USER", "SCHEMA", "STATUS", "BATCH_POLICY")),
        "provider_roles" to listOf("WRP_REGISTRAR", "WALLET_PROVIDER", "PID_PROVIDER", "RP_ACCESS_CA", "DEMO_MEMBERSHIP"),
        "source_profiles" to listOf("synthetic-registry-v1"),
    ))
    val definitionDigest = digest(definition)
    val profile = "synthetic-full-v1"
    val issued = now.minusSeconds(60)
    val state = canonical(mapOf("definition_sha256" to definitionDigest, "state" to "APPROVED",
        "effective_from" to issued.toString(), "effective_until" to teardown.toString()))
    val deployment = canonical(mapOf("definition_sha256" to definitionDigest, "profile_id" to profile, "execution_overlay" to FULL_OVERLAY))
    val index = canonical(mapOf("namespace" to CATALOGUE_NAMESPACE, "snapshot_version" to 1,
        "previous_snapshot_reference" to "NONE_INITIAL", "definition_sha256" to definitionDigest,
        "state_sha256" to digest(state), "deployment_sha256" to digest(deployment)))
    val manifest = jws(mapOf("alg" to "ES256", "kid" to kid(RELEASE, release.public),
        "typ" to "application/vnd.bg-open-wallet.release-manifest.v1+jws"),
        mapOf("run_id" to run, "profile_id" to profile, "execution_overlay" to FULL_OVERLAY,
            "active_local_profile_manifest_digest" to digest(index), "issued_at" to issued.toString(),
            "expires_at" to teardown.toString()), release)
    val publication = CataloguePublication(Path.of("/tmp/catalogue"), catalogueVerifier(),
        FourEyes("demo-catalogue", emptyList()), clock, 1)
    publication.publishFixture(CatalogueEnvelope(manifest, index, definition, state, deployment))
    val server = server()
    server.health()
    server.createContext("/snapshots/", CatalogueReadApi(publication))
    server.start()
    awaitShutdown { server.stop(0) }
}

internal fun attest() {
    val member = keyPair(MEMBER)
    val memberCert = certificate("Demo membership credential signer", "Demo membership credential signer", member, member, 60, false)
    val signer = object : MembershipSigning {
        override val publicKey = member.public
        override val expiresAt = teardown
        override val certificateChainDer = listOf(memberCert.encoded)
        override fun sign(input: ByteArray) = sign(member, input)
    }
    val statusKey = keyPair("membership-status-signer")
    val statusSigner = object : ProjectionSigner {
        override val logicalKeyId = "membership-status-signer"
        override val keyVersionId = kid(logicalKeyId, statusKey.public)
        override fun publicKeySpki() = statusKey.public.encoded
        override fun leafCertificateDer(): ByteArray = error("Membership status uses a pinned key")
        override fun signP1363(signingInput: ByteArray) = sign(statusKey, signingInput)
    }
    val status = MembershipStatus(clock, teardown, run, "demo", statusSigner, object : TrustProjectionAuthority {
        override fun requireCurrent(logicalKeyId: String, keyVersionId: String) {
            check(logicalKeyId == statusSigner.logicalKeyId && keyVersionId == statusSigner.keyVersionId)
        }
    })
    val validWalletStatus = listOf("wia", "ka").map { "https://status.bg-open-wallet.test/$it/v1/$run/demo" }.toSet()
    val issuer = MembershipIssuer(FULL_OVERLAY, run, clock, teardown, CatalogueCache(catalogueVerifier(), clock, 1),
        signer, DeferredCipher(), MembershipStatusBinding(status), "https://auth.membership.bg-open-wallet.test",
        publicKey("membership-authorisation-signer"), publicKey("membership-attestation-ca"),
        MembershipAttestationSigners(listOf(publicKey("membership-wia").encoded), listOf(publicKey("membership-ka").encoded)),
        { uri, index, time -> check(uri in validWalletStatus && index == 55 && time < teardown) }, RULEBOOK, standardPin, setOf("member"))
    issuer.refreshCatalogue(currentCatalogue())
    val service = MembershipApplication.start(issuer, tls(), InetSocketAddress(8443))
    val scheduler = Executors.newSingleThreadScheduledExecutor()
    val refresh = status.scheduleRefresh(scheduler)
    val publication = server(8080).apply {
        health()
        createContext(URI(status.uri).path) { exchange ->
            if (exchange.requestMethod != "GET" || exchange.requestURI.toString() != URI(status.uri).path) {
                exchange.send("{}", 404)
            } else {
                runCatching { status.current().compact.bytes().toString(Charsets.US_ASCII) }
                    .onSuccess { exchange.send(it, type = "application/statuslist+jwt") }
                    .onFailure { exchange.send("{}", 503) }
            }
        }
        start()
    }
    awaitShutdown { publication.stop(0); refresh.close(); scheduler.shutdownNow(); service.close() }
}

internal fun currentCatalogue(): CatalogueEnvelope {
    val snapshot = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build().use { client ->
        client.send(HttpRequest.newBuilder(URI("http://svc-catalogue:8080/snapshots/current"))
            .timeout(Duration.ofSeconds(5)).build(), HttpResponse.BodyHandlers.ofByteArray())
    }
    if (snapshot.statusCode() != 200) throw java.io.IOException("Catalogue unavailable")
    return CataloguePublication.decode(snapshot.body())
}

private class DeferredCipher : MembershipDeferredCryptography {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val random = SecureRandom()
    private data class Sealed(val nonce: ByteArray, val bytes: ByteArray) : MembershipSealedState

    override fun seal(binding: ByteArray, plaintext: ByteArray): MembershipSealedState {
        val nonce = ByteArray(12).also(random::nextBytes)
        return Sealed(nonce, crypt(Cipher.ENCRYPT_MODE, nonce, binding, plaintext))
    }

    override fun open(binding: ByteArray, sealed: MembershipSealedState): ByteArray {
        require(sealed is Sealed)
        return crypt(Cipher.DECRYPT_MODE, sealed.nonce, binding, sealed.bytes)
    }

    private fun crypt(mode: Int, nonce: ByteArray, binding: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, key, GCMParameterSpec(128, nonce))
            updateAAD(binding)
            doFinal(data)
        }
}
