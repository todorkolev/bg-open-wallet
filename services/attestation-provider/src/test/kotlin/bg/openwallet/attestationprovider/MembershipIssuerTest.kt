package bg.openwallet.attestationprovider

import bg.openwallet.services.catalogue.CatalogueFixture
import bg.openwallet.services.catalogue.FULL_OVERLAY
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.MEMBERSHIP_PROFILE
import bg.openwallet.services.catalogue.MEMBERSHIP_VCT
import bg.openwallet.statusservice.MembershipStatus
import bg.openwallet.statusservice.ProjectionSigner
import bg.openwallet.statusservice.TrustProjectionAuthority
import bg.openwallet.validationservice.FullCredentialContext
import bg.openwallet.validationservice.FullCredentialFinding
import bg.openwallet.validationservice.FullCredentialTrust
import bg.openwallet.validationservice.FullCredentialType
import bg.openwallet.validationservice.FullIssuerBinding
import bg.openwallet.validationservice.FullSdJwtVerifier
import bg.openwallet.validationservice.LocalStatus
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyStore
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

fun main() {
    val cases = listOf(::offerAndImmediate, ::offerRedemptionRefusals, ::boundedConsumedOffers, ::deferredCompletion, ::deferredCancellationAndExpiry,
        ::batchKeys, ::userReissuance, ::issuerReissuance, ::invalidProofs, ::crossedAttestationSigners,
        ::catalogueRefusal, ::deferredStatusRefusal, ::nonceAuthenticationAndExpiry, ::credentialOverHttpsAfterAnonymousRequests,
        ::boundedConcurrencyAndSlowlorisDeadline, ::issuedMembershipPassesFullSdJwtVerifier)
    cases.forEach { it(); println("PASS membership issuer ${it.name}") }
}

private const val AUTHORIZATION_SERVER = "https://auth.membership.bg-open-wallet.test"

private class MembershipFixture(embeddedClaims: Set<String> = setOf("member"), capacity: Int = 4096) {
    val catalogue = CatalogueFixture()
    val signerRootKey = CatalogueFixture.keyPair()
    val signerKey = catalogue.credentialSigner
    val authorizationKey = CatalogueFixture.keyPair()
    val walletAuthority = CatalogueFixture.keyPair()
    val wiaAttester = CatalogueFixture.keyPair()
    val kaAttester = CatalogueFixture.keyPair()
    val dpopKey = CatalogueFixture.keyPair()
    val walletJwk = PublicJwk.fromKey(dpopKey.public)
    val clock = catalogue.clock
    val teardown = catalogue.teardown
    val expiresAt = clock.instant().plusSeconds(10_800)
    val signerRootCertDer: ByteArray = JcaX509v3CertificateBuilder(
        X500Name("CN=Membership Issuer Root"), BigInteger.ONE,
        Date.from(clock.instant().minusSeconds(3600)), Date.from(teardown.plusSeconds(86_400)),
        X500Name("CN=Membership Issuer Root"), signerRootKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    }.build(JcaContentSignerBuilder("SHA256withECDSA").build(signerRootKey.private)).encoded
    val signerLeafCertDer: ByteArray = JcaX509v3CertificateBuilder(
        X500Name("CN=Membership Issuer Root"), BigInteger.TWO,
        Date.from(clock.instant().minusSeconds(3600)), Date.from(teardown),
        X500Name("CN=Membership Issuer Leaf"), signerKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    }.build(JcaContentSignerBuilder("SHA256withECDSA").build(signerRootKey.private)).encoded
    val cache = catalogue.cache()
    val status = MembershipTestStatus(catalogue)
    val cipher = TestCipher()
    var walletStatusValid = true
    val issuer = MembershipIssuer(FULL_OVERLAY, catalogue.runId, clock, teardown, cache,
        object : MembershipSigning {
            override val publicKey = signerKey.public
            override val expiresAt = this@MembershipFixture.expiresAt
            override val certificateChainDer = listOf(signerLeafCertDer)
            override fun sign(input: ByteArray): ByteArray = signLow(signerKey, input)
        }, cipher, status, AUTHORIZATION_SERVER, authorizationKey.public, walletAuthority.public,
        MembershipAttestationSigners(listOf(wiaAttester.public.encoded), listOf(kaAttester.public.encoded)),
        { _, _, _ -> check(walletStatusValid) }, catalogue.rulebook, catalogue.pin, embeddedClaims, capacity = capacity)
    private val rng = SecureRandom()
    private val walletCertificates = listOf(wiaAttester, kaAttester).mapIndexed { index, attester ->
        attester to JcaX509v3CertificateBuilder(X500Name("CN=MembershipFixture Root"), BigInteger.valueOf(index + 1L),
            Date.from(clock.instant().minusSeconds(3600)), Date.from(teardown), X500Name("CN=MembershipFixture Leaf"), attester.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(walletAuthority.private)).encoded
    }.toMap()

    fun refresh() = issuer.refreshCatalogue(catalogue.envelope())

    data class Bundle(val request: MembershipCredentialRequest, val holderKeys: List<KeyPair>) {
        val token get() = request.accessToken
    }

    fun request(
        mode: MembershipMode, trigger: ReissuanceTrigger? = null, offerState: String = issuer.offer(mode).issuerState,
        keys: List<KeyPair> = List(if (trigger == ReissuanceTrigger.BATCH_POLICY) 2 else mode.cardinality) { CatalogueFixture.keyPair() },
        proofNonce: String = issuer.nonce(), kaNonce: String = proofNonce,
        wiaSigner: KeyPair = wiaAttester, kaSigner: KeyPair = kaAttester,
    ): Bundle {
        val now = clock.instant()
        val wia = attested("oauth-client-attestation+jwt", wiaSigner, JSON.createObjectNode()
            .set("cnf", JSON.createObjectNode().set("jwk", walletJwk.node()))
            .put("exp", now.plusSeconds(900).epochSecond)
            .set("client_status", reference(CanonicalAttestationProfile.wiaStatusUriTemplate)))
        val kas = JSON.createArrayNode()
        val proofs = keys.map { pair ->
            val public = PublicJwk.fromKey(pair.public)
            val wire = JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().add(public.node()))
                .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                .put("iat", now.epochSecond).put("exp", now.plusSeconds(900).epochSecond).put("nonce", kaNonce)
                .set("key_storage", JSON.createArrayNode().add("iso_18045_high"))
                .set("user_authentication", JSON.createArrayNode().add("iso_18045_high"))
                .set("key_storage_status", reference(CanonicalAttestationProfile.kaStatusUriTemplate))
            val ka = attested("key-attestation+jwt", kaSigner, wire)
            kas.add(sha256Hex(ka.toByteArray(Charsets.US_ASCII)))
            val header = header("openid4vci-proof+jwt").put("key_attestation", ka).set("jwk", public.node())
            Jose.sign(header, JSON.createObjectNode().put("aud", MEMBERSHIP_ISSUER).put("nonce", proofNonce)
                .put("iat", now.epochSecond), pair)
        }
        val access = JSON.createObjectNode().put("iss", AUTHORIZATION_SERVER).put("aud", MEMBERSHIP_ISSUER)
            .put("scope", MEMBERSHIP_PROFILE).put("run_id", catalogue.runId).put("issuer_state", offerState)
            .put("iat", now.epochSecond).put("exp", now.plusSeconds(900).epochSecond).put("jti", randomB64(16, rng))
            .put("mode", mode.name).put("trigger", trigger?.name ?: "NONE")
            .put("wia_sha256", sha256Hex(wia.toByteArray(Charsets.US_ASCII))).set("ka_sha256", kas)
            .put("snapshot_reference", cache.current().reference)
            .set("cnf", JSON.createObjectNode().put("jkt", walletJwk.thumbprint()))
        val token = Jose.sign(header("at+jwt")
            .put("kid", deriveKeyVersionId("membership-authorisation-signer", authorizationKey.public)), access, authorizationKey)
        return Bundle(MembershipCredentialRequest(token, dpop(token, MEMBERSHIP_CREDENTIAL_ENDPOINT), wia, proofs), keys)
    }

    fun dpop(token: String, endpoint: String): String {
        val payload = JSON.createObjectNode().put("htu", endpoint).put("htm", "POST")
            .put("jti", randomB64(16, rng)).put("iat", clock.instant().epochSecond).put("ath", sha256B64(token))
        return Jose.sign(header("dpop+jwt").set("jwk", walletJwk.node()), payload, dpopKey)
    }

    fun verify(credential: String, holder: KeyPair): ObjectNode {
        val pieces = credential.split('~')
        check(pieces.size == 3 && pieces[2].isEmpty())
        val jws = Jose.decode(pieces[0])
        Jose.verify(jws, signerKey.public)
        check(jws.header.memberText("typ") == "dc+sd-jwt")
        check(jws.header.propertyNames().toSet() == setOf("alg", "kid", "typ", "x5c"))
        check(jws.header["x5c"].isArray && jws.header["x5c"].size() == 1 &&
            jws.header["x5c"][0].asString() == Base64.getEncoder().encodeToString(signerLeafCertDer))
        val payload = jws.payload
        check(payload.propertyNames().toSet() == setOf("iss", "vct", "iat", "nbf", "exp", "cnf", "status",
            "disclosure_policy", "_sd", "_sd_alg"))
        check(payload["nbf"].asLong() == payload["iat"].asLong())
        check(payload.memberText("vct") == MEMBERSHIP_VCT && payload.memberText("iss") == MEMBERSHIP_ISSUER)
        check(payload["exp"].asLong() == expiresAt.epochSecond)
        check(PublicJwk.from(payload["cnf"]["jwk"]) == PublicJwk.fromKey(holder.public))
        check(payload["_sd"].size() == 1 && payload["_sd"][0].asString() == sha256B64(pieces[1]))
        val disclosure = JSON.readTree(decodeBase64Url(pieces[1]))
        check(disclosure.size() == 3 && decodeBase64Url(disclosure[0].asString()).size == 16 &&
            disclosure[1].asString() == "member" && disclosure[2].isBoolean && disclosure[2].asBoolean())
        check(payload["disclosure_policy"]["claims"][0].asString() == "member")
        val reference = payload["status"]["status_list"]
        check(reference["uri"].asString() == status.uri)
        return payload
    }

    private fun reference(template: String) = JSON.createObjectNode().put("exp", teardown.epochSecond).set("status",
        JSON.createObjectNode().set("status_list", JSON.createObjectNode()
            .put("uri", template.replace("{run_id}", catalogue.runId).replace("{list_id}", "b".repeat(22)))
            .put("idx", 55)))

    private fun attested(type: String, signer: KeyPair, payload: ObjectNode): String = Jose.sign(
        header(type).set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(walletCertificates.getValue(signer)))),
        payload, signer,
    )

    private fun header(type: String) = JSON.createObjectNode().put("alg", "ES256").put("typ", type)
}

private class MembershipTestStatus(fixture: CatalogueFixture) : MembershipStatusCounterpart {
    private val key = CatalogueFixture.keyPair()
    private val signer = object : ProjectionSigner {
        override val logicalKeyId = "membership-status-signer"
        override val keyVersionId = CatalogueFixture.kid(logicalKeyId, key)
        override fun publicKeySpki(): ByteArray = key.public.encoded
        override fun leafCertificateDer(): ByteArray = error("membership signer is trust-projection-bound")
        override fun signP1363(signingInput: ByteArray): ByteArray = signLow(key, signingInput)
    }
    private val authority = object : TrustProjectionAuthority {
        override fun requireCurrent(logicalKeyId: String, keyVersionId: String) {
            check(logicalKeyId == signer.logicalKeyId && keyVersionId == signer.keyVersionId)
        }
    }
    private val status = MembershipStatus(fixture.clock, fixture.teardown, fixture.runId, "list", signer, authority)
    private val binding = MembershipStatusBinding(status)
    val uri: String get() = status.uri
    var assignments = 0
        private set

    override fun <T> allocate(count: Int, validUntil: Instant, produce: (List<MembershipStatusReference>) -> T): T =
        binding.allocate(count, validUntil, produce).also { assignments += count }
}

private fun signLow(key: KeyPair, input: ByteArray): ByteArray {
    val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val raw = CatalogueFixture.sign(key, input)
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    val low = minOf(s, order.subtract(s)).toByteArray().takeLast(32).toByteArray()
    return raw.copyOfRange(0, 32) + ByteArray(32 - low.size) + low
}

private class TestCipher : MembershipDeferredCryptography {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    var sealedCount = 0
    var openCount = 0
    private data class Record(val nonce: ByteArray, val encrypted: ByteArray) : MembershipSealedState
    override fun seal(binding: ByteArray, plaintext: ByteArray): MembershipSealedState {
        val nonce = ByteArray(12).also(SecureRandom()::nextBytes)
        val ciphertext = crypt(Cipher.ENCRYPT_MODE, nonce, binding, plaintext)
        check(!ciphertext.contentEquals(plaintext))
        sealedCount++
        return Record(nonce, ciphertext)
    }
    override fun open(binding: ByteArray, sealed: MembershipSealedState): ByteArray {
        openCount++
        sealed as Record
        return crypt(Cipher.DECRYPT_MODE, sealed.nonce, binding, sealed.encrypted)
    }
    private fun crypt(mode: Int, nonce: ByteArray, binding: ByteArray, data: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, key, GCMParameterSpec(128, nonce)); updateAAD(binding); doFinal(data)
        }
}

private fun offerAndImmediate() {
    val f = MembershipFixture()
    f.refresh()
    val offer = f.issuer.offer(MembershipMode.IMMEDIATE)
    val json = JSON.readTree(offer.json().bytes())
    check(json["credential_issuer"].asString() == MEMBERSHIP_ISSUER &&
        json["grants"]["authorization_code"]["issuer_state"].asString() == offer.issuerState)
    val bundle = f.request(MembershipMode.IMMEDIATE, offerState = offer.issuerState)
    val result = f.issuer.credential(bundle.request) as MembershipResult.Issued
    f.verify(result.credentials.single(), bundle.holderKeys.single())
    refusal(MembershipFailure.REPLAY) { f.issuer.credential(bundle.request) }
    val replay = bundle.request.copy(dpop = f.dpop(bundle.token, MEMBERSHIP_CREDENTIAL_ENDPOINT))
    check((f.issuer.credential(replay) as MembershipResult.Issued).credentials == result.credentials)
    check(f.status.assignments == 1)
}

private fun offerRedemptionRefusals() {
    val f = MembershipFixture()
    f.refresh()
    val offer = f.issuer.offer(MembershipMode.IMMEDIATE).issuerState
    val (encoded, tag) = offer.split('.')
    val payload = JSON.readTree(decodeBase64Url(encoded)) as ObjectNode
    val tampered = B64.encodeToString(Jcs.encode(payload.put("offer_id", randomB64(16, SecureRandom())))) + "." + tag

    refusal(MembershipFailure.INVALID_OFFER) {
        f.issuer.credential(f.request(MembershipMode.IMMEDIATE, offerState = tampered).request)
    }
    refusal(MembershipFailure.INVALID_OFFER) {
        f.issuer.credential(f.request(MembershipMode.DEFERRED, offerState = offer).request)
    }
    val wrongProof = f.request(MembershipMode.IMMEDIATE, offerState = offer, kaNonce = f.issuer.nonce())
    refusal(MembershipFailure.INVALID_PROOF) { f.issuer.credential(wrongProof.request) }
    f.issuer.credential(f.request(MembershipMode.IMMEDIATE, offerState = offer).request)
    refusal(MembershipFailure.INVALID_OFFER) {
        f.issuer.credential(f.request(MembershipMode.IMMEDIATE, offerState = offer).request)
    }
    val unconsumed = f.issuer.offer(MembershipMode.IMMEDIATE).issuerState
    f.clock.advance(900)
    listOf(offer, unconsumed).forEach { expired ->
        refusal(MembershipFailure.INVALID_OFFER) {
            f.issuer.credential(f.request(MembershipMode.IMMEDIATE, offerState = expired).request)
        }
    }
    check(f.status.assignments == 1)
}

private fun boundedConsumedOffers() {
    val f = MembershipFixture(capacity = 2)
    f.refresh()
    val start = f.clock.instant()
    val mode = MembershipMode.IMMEDIATE
    repeat(2) {
        f.issuer.credential(f.request(mode).request)
        f.clock.advance(66)
    }
    val offer = f.issuer.offer(mode).issuerState
    refusal(MembershipFailure.CAPACITY) {
        f.issuer.credential(f.request(mode, offerState = offer).request)
    }
    f.clock.time = start.plusSeconds(MEMBERSHIP_OFFER_LIFETIME_SECONDS)
    f.issuer.credential(f.request(mode, offerState = offer).request)
    check(f.status.assignments == 3)
}

private fun deferredCompletion() {
    val f = MembershipFixture()
    f.refresh()
    val bundle = f.request(MembershipMode.DEFERRED)
    val pending = f.issuer.credential(bundle.request) as MembershipResult.Deferred
    check(f.cipher.sealedCount == 1 && f.status.assignments == 0)
    fun complete() = f.issuer.complete(pending.transactionId, bundle.token, f.dpop(bundle.token, MEMBERSHIP_DEFERRED_ENDPOINT))
    refusal(MembershipFailure.ISSUANCE_PENDING) { complete() }
    f.clock.advance(1)
    val result = complete()
    f.verify(result.credentials.single(), bundle.holderKeys.single())
    check(complete().credentials == result.credentials && f.status.assignments == 1 && f.cipher.openCount == 1)
}

private fun deferredCancellationAndExpiry() {
    for (cancelled in listOf(true, false)) {
        val f = MembershipFixture()
        f.refresh()
        val bundle = f.request(MembershipMode.DEFERRED)
        val pending = f.issuer.credential(bundle.request) as MembershipResult.Deferred
        if (cancelled) f.issuer.cancel(pending.transactionId, bundle.token, f.dpop(bundle.token, "$MEMBERSHIP_DEFERRED_ENDPOINT/cancel"))
        else f.clock.advance(900)
        refusal(if (cancelled) MembershipFailure.INVALID_TRANSACTION_ID else MembershipFailure.INVALID_TOKEN) {
            f.issuer.complete(pending.transactionId, bundle.token, f.dpop(bundle.token, MEMBERSHIP_DEFERRED_ENDPOINT))
        }
        check(f.status.assignments == 0 && f.cipher.openCount == 0)
    }
}

private fun batchKeys() {
    val f = MembershipFixture()
    f.refresh()
    val bundle = f.request(MembershipMode.BATCH)
    val result = f.issuer.credential(bundle.request) as MembershipResult.Issued
    val entries = result.credentials.zip(bundle.holderKeys) { credential, key -> f.verify(credential, key) }
    val indices = entries.map { it["status"]["status_list"]["idx"].asInt() }
    check(indices.size == 2 && indices.distinct().size == 2)
    val reused = f.request(MembershipMode.IMMEDIATE, keys = listOf(bundle.holderKeys.first()))
    refusal(MembershipFailure.REPLAY) { f.issuer.credential(reused.request) }
}

private fun userReissuance() {
    val f = MembershipFixture()
    f.refresh()
    val unauthorized = f.request(MembershipMode.USER_REISSUANCE)
    refusal(MembershipFailure.INVALID_TOKEN) { f.issuer.credential(unauthorized.request) }
    val bundle = f.request(MembershipMode.USER_REISSUANCE, ReissuanceTrigger.USER)
    val result = f.issuer.credential(bundle.request) as MembershipResult.Issued
    f.verify(result.credentials.single(), bundle.holderKeys.single())
}

private fun issuerReissuance() {
    for (trigger in listOf(ReissuanceTrigger.SCHEMA, ReissuanceTrigger.STATUS, ReissuanceTrigger.BATCH_POLICY)) {
        val f = MembershipFixture()
        f.refresh()
        val bundle = f.request(MembershipMode.ISSUER_REISSUANCE, trigger)
        val result = f.issuer.credential(bundle.request) as MembershipResult.Issued
        check(result.credentials.size == if (trigger == ReissuanceTrigger.BATCH_POLICY) 2 else 1)
        result.credentials.zip(bundle.holderKeys) { credential, key -> f.verify(credential, key) }
    }
}

private fun crossedAttestationSigners() {
    val fixture = MembershipFixture()
    fixture.refresh()
    check(runCatching {
        MembershipAttestationSigners(listOf(fixture.wiaAttester.public.encoded), listOf(fixture.wiaAttester.public.encoded))
    }.exceptionOrNull() is IllegalArgumentException)

    val wiaCrossed = fixture.request(MembershipMode.IMMEDIATE, wiaSigner = fixture.kaAttester)
    val kaCrossed = fixture.request(MembershipMode.IMMEDIATE, kaSigner = fixture.wiaAttester)
    listOf(wiaCrossed, kaCrossed).forEach { bundle ->
        val failure = runCatching { fixture.issuer.credential(bundle.request) }.exceptionOrNull() as? MembershipRefusal
        check(failure?.reason == MembershipFailure.INVALID_PROOF)
    }
    fixture.issuer.credential(fixture.request(MembershipMode.IMMEDIATE).request)
}

private fun invalidProofs() {
    val f = MembershipFixture()
    f.refresh()
    val bundle = f.request(MembershipMode.IMMEDIATE, kaNonce = f.issuer.nonce())
    refusal(MembershipFailure.INVALID_PROOF) { f.issuer.credential(bundle.request) }
    val duplicate = CatalogueFixture.keyPair()
    val batch = f.request(MembershipMode.BATCH, keys = listOf(duplicate, duplicate))
    refusal(MembershipFailure.INVALID_PROOF) { f.issuer.credential(batch.request) }
    val wrong = f.request(MembershipMode.IMMEDIATE)
    refusal(MembershipFailure.INVALID_PROOF) {
        f.issuer.credential(wrong.request.copy(dpop = f.dpop(wrong.token, MEMBERSHIP_DEFERRED_ENDPOINT)))
    }
    check(f.status.assignments == 0)
}

private fun catalogueRefusal() {
    val f = MembershipFixture()
    refusal(MembershipFailure.POLICY_REFUSED) { f.issuer.offer(MembershipMode.IMMEDIATE) }
    f.issuer.refreshCatalogue(f.catalogue.envelope(membershipIncluded = false))
    refusal(MembershipFailure.POLICY_REFUSED) { f.issuer.offer(MembershipMode.IMMEDIATE) }
    val conflicting = MembershipFixture(embeddedClaims = emptySet())
    conflicting.refresh()
    refusal(MembershipFailure.POLICY_REFUSED) { conflicting.issuer.offer(MembershipMode.IMMEDIATE) }
    val stale = MembershipFixture()
    stale.refresh()
    stale.clock.advance(7200)
    refusal(MembershipFailure.POLICY_REFUSED) { stale.issuer.offer(MembershipMode.IMMEDIATE) }
}

private fun deferredStatusRefusal() {
    val f = MembershipFixture()
    f.refresh()
    val bundle = f.request(MembershipMode.DEFERRED)
    val pending = f.issuer.credential(bundle.request) as MembershipResult.Deferred
    f.clock.advance(1)
    f.walletStatusValid = false
    fun complete() = f.issuer.complete(pending.transactionId, bundle.token, f.dpop(bundle.token, MEMBERSHIP_DEFERRED_ENDPOINT))
    refusal(MembershipFailure.INVALID_TRANSACTION_ID) { complete() }
    f.walletStatusValid = true
    refusal(MembershipFailure.INVALID_TRANSACTION_ID) { complete() }
    check(f.status.assignments == 0)
}

private fun nonceAuthenticationAndExpiry() {
    val f = MembershipFixture()
    f.refresh()
    val nonce = f.issuer.nonce()
    val mode = MembershipMode.IMMEDIATE
    val wire = decodeBase64Url(nonce)
    check(wire.size == 32)
    for (offset in listOf(0, 8, 16)) {
        val tampered = wire.copyOf()
        tampered[offset] = (tampered[offset].toInt() xor 1).toByte()
        refusal(MembershipFailure.INVALID_NONCE) {
            f.issuer.credential(f.request(mode, proofNonce = B64.encodeToString(tampered)).request)
        }
    }
    check(f.issuer.consumedNonceCount() == 0)
    f.issuer.credential(f.request(mode, proofNonce = nonce).request)
    check(f.issuer.consumedNonceCount() == 1)
    refusal(MembershipFailure.INVALID_NONCE) { f.issuer.credential(f.request(mode, proofNonce = nonce).request) }

    val untouched = f.issuer.nonce()
    f.clock.advance(300)
    f.issuer.purge()
    check(f.issuer.consumedNonceCount() == 0)
    refusal(MembershipFailure.INVALID_NONCE) { f.issuer.credential(f.request(mode, proofNonce = untouched).request) }
}

private fun credentialOverHttpsAfterAnonymousRequests() {
    val f = MembershipFixture()
    f.refresh()
    repeat(5_001) {
        f.issuer.offer(MembershipMode.IMMEDIATE)
        check(decodeBase64Url(f.issuer.nonce()).size == 32)
    }
    check(f.issuer.consumedNonceCount() == 0)
    val key = CatalogueFixture.keyPair()
    val principal = X500Name("CN=membership.issuer.bg-open-wallet.test")
    val now = Instant.now()
    val leaf = JcaX509CertificateConverter().getCertificate(JcaX509v3CertificateBuilder(
        principal, BigInteger.ONE, Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(3600)), principal, key.public,
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private)))
    val password = "synthetic-fixture".toCharArray()
    val serverStore = KeyStore.getInstance("PKCS12").apply {
        load(null)
        setKeyEntry("server", key.private, password, arrayOf(leaf))
    }
    val serverKeys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(serverStore, password)
    }
    val clientStore = KeyStore.getInstance("PKCS12").apply { load(null); setCertificateEntry("server", leaf) }
    val clientTrust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(clientStore) }
    val serverContext = SSLContext.getInstance("TLS").apply { init(serverKeys.keyManagers, null, null) }
    val clientContext = SSLContext.getInstance("TLS").apply { init(null, clientTrust.trustManagers, null) }
    val loopback = InetAddress.getLoopbackAddress()
    MembershipApplication.start(f.issuer, serverContext, InetSocketAddress(loopback, 0)).use { app ->
        fun post(path: String, body: ByteArray, extraHeaders: List<String> = emptyList()): ObjectNode {
            val headers = listOf("POST $path HTTP/1.1", "Host: membership.issuer.bg-open-wallet.test",
                "Content-Type: application/json", "Content-Length: ${body.size}", "Connection: close") + extraHeaders
            val request = headers.joinToString("\r\n", postfix = "\r\n\r\n")
            return (clientContext.socketFactory.createSocket(loopback, app.localPort) as SSLSocket).use { socket ->
                socket.soTimeout = 5_000
                socket.getOutputStream().apply { write(request.toByteArray(Charsets.US_ASCII)); write(body); flush() }
                val response = socket.getInputStream().readAllBytes().decodeToString()
                check(response.startsWith("HTTP/1.1 200 ")) { response.substringBefore("\r\n") }
                JSON.readTree(response.substringAfter("\r\n\r\n")) as ObjectNode
            }
        }
        val offer = post("/credential-offer", Jcs.encode(JSON.createObjectNode().put("mode", "IMMEDIATE")))
        val nonce = post("/nonce", ByteArray(0))["c_nonce"].asString()
        check(decodeBase64Url(nonce).size == 32 && f.issuer.consumedNonceCount() == 0)
        val bundle = f.request(MembershipMode.IMMEDIATE, offerState = offer["grants"]["authorization_code"]["issuer_state"].asString(),
            proofNonce = nonce)
        val req = bundle.request
        val body = Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", MEMBERSHIP_PROFILE)
            .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(req.jwtProofs.single()))))
        val result = post("/credential", body, listOf("Authorization: DPoP ${req.accessToken}",
            "DPoP: ${req.dpop}", "OAuth-Client-Attestation: ${req.wia}"))
        f.verify(result["credentials"][0]["credential"].asString(), bundle.holderKeys.single())
    }
}

private fun boundedConcurrencyAndSlowlorisDeadline() {
    val f = MembershipFixture()
    f.refresh()
    val key = CatalogueFixture.keyPair()
    val leaf = JcaX509CertificateConverter().getCertificate(JcaX509v3CertificateBuilder(
        X500Name("CN=membership.issuer.bg-open-wallet.test"), BigInteger.TWO,
        Date.from(f.clock.instant().minusSeconds(60)), Date.from(f.teardown),
        X500Name("CN=membership.issuer.bg-open-wallet.test"), key.public,
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private)))
    val password = "synthetic-fixture".toCharArray()
    val serverStore = KeyStore.getInstance("PKCS12").apply { load(null); setKeyEntry("server", key.private, password, arrayOf(leaf)) }
    val serverKeys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(serverStore, password) }
    val clientStore = KeyStore.getInstance("PKCS12").apply { load(null); setCertificateEntry("server", leaf) }
    val clientTrust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(clientStore) }
    val serverContext = SSLContext.getInstance("TLS").apply { init(serverKeys.keyManagers, null, null) }
    val clientContext = SSLContext.getInstance("TLS").apply { init(null, clientTrust.trustManagers, null) }
    val loopback = InetAddress.getLoopbackAddress()
    MembershipApplication.start(
        f.issuer, serverContext, InetSocketAddress(loopback, 0),
        maxConcurrentRequests = 2, requestTimeout = java.time.Duration.ofMillis(400),
    ).use { app ->
        check((System.getProperty("sun.net.httpserver.maxReqTime")?.toIntOrNull() ?: 0) > 0)
        check((System.getProperty("sun.net.httpserver.maxRspTime")?.toIntOrNull() ?: 0) > 0)
        val stalled = List(2) {
            (clientContext.socketFactory.createSocket(loopback, app.localPort) as SSLSocket).apply {
                soTimeout = 2_000
                startHandshake()
                getOutputStream().write(
                    ("POST /credential-offer HTTP/1.1\r\n" +
                        "Host: membership.issuer.bg-open-wallet.test\r\n" +
                        "Content-Type: application/json\r\n" +
                        "Content-Length: 100\r\n\r\n{\"").toByteArray(Charsets.US_ASCII),
                )
                getOutputStream().flush()
            }
        }
        try {
            val waitDeadline = System.nanoTime() + java.time.Duration.ofSeconds(3).toNanos()
            while (app.availablePermits() > 0 && System.nanoTime() < waitDeadline) Thread.sleep(10)
            check(app.availablePermits() == 0) { "expected stalled TLS requests to occupy permits" }

            (clientContext.socketFactory.createSocket(loopback, app.localPort) as SSLSocket).use { socket ->
                socket.soTimeout = 3_000
                val req = "GET /.well-known/openid-credential-issuer HTTP/1.1\r\n" +
                    "Host: membership.issuer.bg-open-wallet.test\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().apply { write(req.toByteArray(Charsets.US_ASCII)); flush() }
                val resp = socket.getInputStream().readAllBytes().decodeToString()
                check(resp.startsWith("HTTP/1.1 503 ")) { "expected 503 when saturated, got ${resp.substringBefore("\r\n")}" }
                check("temporarily_unavailable" in resp)
            }

            val releaseDeadline = System.nanoTime() + java.time.Duration.ofSeconds(3).toNanos()
            while (app.availablePermits() < 2 && System.nanoTime() < releaseDeadline) Thread.sleep(20)
            check(app.availablePermits() == 2) { "stalled TLS requests did not release permits: ${app.availablePermits()}" }
        } finally {
            stalled.forEach { runCatching { it.close() } }
        }
        (clientContext.socketFactory.createSocket(loopback, app.localPort) as SSLSocket).use { socket ->
            socket.soTimeout = 3_000
            val req = "GET /.well-known/openid-credential-issuer HTTP/1.1\r\n" +
                "Host: membership.issuer.bg-open-wallet.test\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().apply { write(req.toByteArray(Charsets.US_ASCII)); flush() }
            val resp = socket.getInputStream().readAllBytes().decodeToString()
            check(resp.startsWith("HTTP/1.1 200 ")) { "expected 200 after recovery, got ${resp.substringBefore("\r\n")}" }
        }
    }
}

private fun issuedMembershipPassesFullSdJwtVerifier() {
    val f = MembershipFixture()
    f.refresh()
    val bundle = f.request(MembershipMode.IMMEDIATE)
    val issued = (f.issuer.credential(bundle.request) as MembershipResult.Issued).credentials.single()
    val holderKey = bundle.holderKeys.single()
    val audience = "https://membership.rp.bg-open-wallet.test"
    val nonce = "membership-end-to-end-nonce-123456"
    val kbJwt = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "kb+jwt"),
        JSON.createObjectNode()
            .put("aud", audience)
            .put("iat", f.clock.instant().epochSecond)
            .put("nonce", nonce)
            .put("sd_hash", sha256B64(issued)),
        holderKey,
    )
    val presentation = issued + kbJwt
    val verifier = FullSdJwtVerifier(f.clock, object : FullCredentialTrust {
        override fun issuer(type: FullCredentialType, now: Instant): FullIssuerBinding? =
            if (type == FullCredentialType.MEMBERSHIP) FullIssuerBinding(
                keyId = deriveKeyVersionId("membership-credential-signer", f.signerKey.public),
                leafSpkiSha256 = sha256Hex(f.signerKey.public.encoded),
                usableUntil = f.teardown,
                trustedRootDer = f.signerRootCertDer,
            ) else null

        override fun status(type: FullCredentialType, referenceUri: String, index: Int, now: Instant): LocalStatus =
            if (type == FullCredentialType.MEMBERSHIP && referenceUri == f.status.uri) LocalStatus.VALID else LocalStatus.UNKNOWN
    })
    val result = verifier.verifyMembership(presentation, FullCredentialContext(audience, nonce))
    check(result.valid) { "expected VALIDATED, got ${result.finding}" }
    check(result.finding == FullCredentialFinding.VALIDATED)
}

private fun refusal(expected: MembershipFailure, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? MembershipRefusal
    check(failure?.reason == expected) { "Expected $expected, got ${failure?.reason}" }
}
