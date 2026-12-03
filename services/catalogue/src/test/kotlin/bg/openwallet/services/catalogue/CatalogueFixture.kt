package bg.openwallet.services.catalogue

import org.erdtman.jcs.JsonCanonicalizer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

class FixtureClock(var time: Instant = Instant.parse("2026-08-01T12:00:00Z")) : Clock() {
    override fun instant(): Instant = time
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = Clock.fixed(time, zone)
    fun advance(seconds: Long) { time = time.plusSeconds(seconds) }
}

class CatalogueFixture(
    val clock: FixtureClock = FixtureClock(),
    val credentialSigner: KeyPair = keyPair(),
) {
    val releaseSigner = keyPair()
    val runId = "q83ve7Y1M5LmrtGzXktVNQ"
    val rulebook = "urn:bg-open-wallet:synthetic:membership-rulebook:1"
    val pin = "a".repeat(64)
    val releaseKeyId = kid("release-manifest-signer", releaseSigner)
    val teardown: Instant = clock.instant().plusSeconds(86_400)

    fun verifier() = CatalogueVerifier(runId, releaseKeyId, releaseSigner.public as ECPublicKey, setOf(rulebook), setOf(pin))
    fun cache() = CatalogueCache(verifier(), clock, 1)

    fun envelope(
        version: Long = 1, previous: String = "NONE_INITIAL", modeClaims: String = """["member"]""",
        issuer: String = MEMBERSHIP_ISSUER, standardPin: String = pin, rule: String = rulebook,
        state: String = "APPROVED", canonicalDefinition: Boolean = true, sourceProfiles: String = """["synthetic-registry-v1"]""",
        until: Instant = clock.instant().plusSeconds(7200), manifestOverlay: String = FULL_OVERLAY,
        membershipIncluded: Boolean = true, proof: ProofProfileDocuments? = null,
        releaseIssuedAt: Instant = clock.instant().minusSeconds(60),
        releaseExpiresAt: Instant = clock.instant().plusSeconds(86_340),
    ): CatalogueEnvelope {
        val membership = if (membershipIncluded) """
          {"issuer":"$issuer","issuer_key_id":"${kid("membership-credential-signer", credentialSigner)}",
            "profile_id":"$MEMBERSHIP_PROFILE","vct":"$MEMBERSHIP_VCT","schema":"$MEMBERSHIP_VCT","rulebook":"$rule",
            "standard_pin":"$standardPin","disclosure_claims":$modeClaims,
            "modes":["IMMEDIATE","DEFERRED","BATCH","USER_REISSUANCE","ISSUER_REISSUANCE","USER","SCHEMA","STATUS","BATCH_POLICY"]}
        """ else "null"
        val definition = canonical("""{"membership":$membership,
            "provider_roles":["WRP_REGISTRAR","WALLET_PROVIDER","PID_PROVIDER","RP_ACCESS_CA","DEMO_MEMBERSHIP"],
            "source_profiles":$sourceProfiles}""").let { if (canonicalDefinition) it else it + byteArrayOf(10) }
        val definitionDigest = catalogueSha256(definition)
        val stateBytes = canonical("""{"definition_sha256":"$definitionDigest","state":"$state",
            "effective_from":"${clock.instant().minusSeconds(60)}","effective_until":"$until"}""")
        val deployment = canonical("""{"definition_sha256":"$definitionDigest",
            "profile_id":"synthetic-full-v1","execution_overlay":"$FULL_OVERLAY"}""")
        val index = canonical("""{"namespace":"$CATALOGUE_NAMESPACE","snapshot_version":$version,
            "previous_snapshot_reference":"$previous","definition_sha256":"$definitionDigest",
            "state_sha256":"${catalogueSha256(stateBytes)}","deployment_sha256":"${catalogueSha256(deployment)}"}""").let {
            if (proof == null) it else {
                val row = exactCatalogueObject(it).set("proof_profile", proof.indexBinding())
                JsonCanonicalizer(catalogueJson.writeValueAsBytes(row)).encodedUTF8
            }
        }
        val digest = catalogueSha256(index)
        val header = canonical("""{"alg":"ES256","kid":"$releaseKeyId",
            "typ":"application/vnd.bg-open-wallet.release-manifest.v1+jws"}""")
        val manifest = canonical("""{"run_id":"$runId","profile_id":"synthetic-full-v1","execution_overlay":"$manifestOverlay",
            "active_local_profile_manifest_digest":"$digest","issued_at":"$releaseIssuedAt",
            "expires_at":"$releaseExpiresAt"}""")
        val input = "${encoder.encodeToString(header)}.${encoder.encodeToString(manifest)}"
        val signature = sign(releaseSigner, input.toByteArray())
        return CatalogueEnvelope("$input.${encoder.encodeToString(signature)}", index, definition, stateBytes, deployment, proof)
    }

    companion object {
        private val encoder = java.util.Base64.getUrlEncoder().withoutPadding()
        fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        fun kid(logical: String, pair: KeyPair) = "$logical.${encoder.encodeToString(
            MessageDigest.getInstance("SHA-256").digest(pair.public.encoded))}"
        fun sign(pair: KeyPair, bytes: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(pair.private)
            update(bytes)
            sign()
        }
        fun canonical(json: String): ByteArray = JsonCanonicalizer(json).encodedUTF8
    }
}
