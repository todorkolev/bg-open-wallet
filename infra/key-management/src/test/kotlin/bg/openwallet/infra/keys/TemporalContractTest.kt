package bg.openwallet.infra.keys

import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64

private fun tj(vararg fields: Pair<String, JsonValue>) = JsonObject(linkedMapOf(*fields))
private fun ts(value: String): JsonValue = JsonString(value)
private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
private fun scalar32(value: BigInteger): ByteArray = value.toByteArray().let { bytes ->
    val tail = bytes.takeLast(32).toByteArray()
    ByteArray(32 - tail.size) + tail
}
private fun keypair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()
private fun ed25519Keypair(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
private fun version(id: String, key: KeyPair) = "$id.${b64(MessageDigest.getInstance("SHA-256").digest(key.public.encoded))}"
private fun history(id: String, key: KeyPair, validUntil: String = "2030-03-01T00:00:00Z", certDerSha256: String = "NONE"): JsonValue {
    val isEd25519 = id in RunBootstrapJws.ed25519KeyHistoryIds
    val jwk = if (isEd25519) {
        val spki = key.public.encoded
        tj("kty" to ts("OKP"), "crv" to ts("Ed25519"), "x" to ts(b64(spki.copyOfRange(spki.size - 32, spki.size))))
    } else {
        val point = (key.public as ECPublicKey).w
        tj("kty" to ts("EC"), "crv" to ts("P-256"),
            "x" to ts(b64(scalar32(point.affineX))), "y" to ts(b64(scalar32(point.affineY))))
    }
    return tj("logical_key_id" to ts(id), "key_version_id" to ts(version(id, key)),
        "artifact_ids" to JsonArray(mutableListOf(ts(when (id) {
            "trust-projection-signer" -> "PROJECTION_TRUST"
            "trusted-time-signer" -> "TRUSTED_TIME_SIGNED_ANCHOR"
            else -> "TRUST_SYNTHETIC_RUN_BOOTSTRAP"
        }))),
        "purpose" to ts("TRUST_BOOTSTRAP"), "algorithm" to ts(if (isEd25519) "ED25519" else "ES256"),
        "public_jwk" to jwk,
        "spki_sha256" to ts(sha(key.public.encoded)), "certificate_der_sha256" to ts(certDerSha256),
        "valid_from" to ts("2029-12-31T00:00:00Z"), "valid_until" to ts(validUntil),
        "signing_not_before" to ts("2029-12-31T00:00:00Z"),
        "signing_not_after" to ts(validUntil),
        "state" to ts("CURRENT"), "activation_sequence" to JsonInteger(1))
}
internal data class TemporalFixture(val payload: ByteArray, val binding: BootstrapBinding,
    val key: KeyPair, val currentTrustKey: KeyPair, val nextKey: KeyPair,
    val timeKey: KeyPair, val anchor0: String)

/** Controlled NON_LIVE_CONTRACT_ONLY anchor: signed by a fixture key that the fixture bootstrap lists. */
internal fun timeAnchor(fixture: TemporalFixture, sequence: Long, issued: Instant, expires: Instant,
                        previousCompact: String?, key: KeyPair = fixture.timeKey): String =
    anchorJws(key, version("trusted-time-signer", fixture.timeKey), fixture.binding.horizon, sequence,
        issued, expires, previousCompact)

private fun anchorJws(key: KeyPair, kid: String, horizon: RunHorizon, sequence: Long, issued: Instant,
                      expires: Instant, previousCompact: String?): String {
    val header = tj("alg" to ts("ES256"), "kid" to ts(kid),
        "typ" to ts("application/vnd.bg-open-wallet.trusted-time-anchor.v1+jws"))
    val payload = tj("profile_id" to ts(horizon.profileId), "run_id" to ts(horizon.runId),
        "sequence" to JsonInteger(sequence), "issued_at" to ts(issued.toString()),
        "expires_at" to ts(expires.toString()),
        "previous_digest" to ts(previousCompact?.let { sha(it.toByteArray(Charsets.US_ASCII)) } ?: "0".repeat(64)))
    val input = b64(CanonicalJson.bytes(header)) + "." + b64(CanonicalJson.bytes(payload))
    val raw = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
    }
    val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    return "$input.${b64(raw.copyOfRange(0, 32) + scalar32(minOf(s, order.subtract(s))))}"
}
/**
 * baseline monotonic_signed_chain_contract.expires_at_rule: EXACTLY issued_at + 24 h. This literal is deliberately
 * independent of the production constant, so every producer of a fixture (unit, live, python) is judged by the contract.
 */
internal fun exactExpiry(issued: Instant): Instant = issued.plus(24, ChronoUnit.HOURS)

/** The one documented exception: the single final head signed at the exact teardown expires 31 days later. */
internal fun finalHeadExpiry(teardown: Instant): Instant = teardown.plus(31, ChronoUnit.DAYS)

private val canonicalFixtureRootKeys = linkedMapOf(
    "PID_MDOC" to "pid-mdoc-iaca",
    "PID_SD_JWT" to "pid-jwt-root-ca",
    "PROOF_OF_AGE_MDOC" to "poa-mdoc-iaca",
    "RP_ACCESS" to "rp-access-ca",
    "SPIFFE_WORKLOAD" to "spire-upstream-ca",
    "SYNTHETIC_DEVICE_SIGNING" to "device-signing-ca",
    "TOKEN_STATUS_LISTS" to "status-root-ca",
    "TRANSPORT_TLS" to "transport-tls-root-ca",
    "WIA_KA" to "wp-wua-root-ca",
)

private val fixtureSharedKeys: Map<String, KeyPair> by lazy {
    RunBootstrapJws.requiredE2eKeyHistoryIds
        .filter { it !in setOf("synthetic-run-bootstrap-signer", "trust-projection-signer", "trusted-time-signer") }
        .associateWith { id -> if (id in RunBootstrapJws.ed25519KeyHistoryIds) ed25519Keypair() else keypair() }
}

private val fixtureLeafArtifacts: Map<String, String> by lazy {
    trustLeaves.values.flatten().associate { (artifact, keyId, _) -> keyId to artifact }
}

internal fun temporalFixture(runLength: java.time.Duration = java.time.Duration.ofHours(25)): TemporalFixture {
    val bootstrap = keypair()
    val trust = keypair()
    val next = keypair()
    val time = keypair()
    val generated = Instant.parse("2030-01-01T00:00:00Z")
    val horizon = RunHorizon("onboarding-synthetic-v1", "SYNTHETIC_E2E_V1", "temporal-contract-run",
        generated, generated.plus(10, ChronoUnit.MINUTES), generated.plus(runLength))
    val validUntil = horizon.expiresAt.plus(31, ChronoUnit.DAYS).toString()
    val anchor0 = anchorJws(time, version("trusted-time-signer", time), horizon, 0, horizon.runStart,
        exactExpiry(horizon.runStart), null)
    val roots = JsonArray(canonicalFixtureRootKeys.entries.map { (name, rootLogicalKeyId) ->
        val rootKey = fixtureSharedKeys.getValue(rootLogicalKeyId)
        val rootSpki = sha(rootKey.public.encoded)
        val rootDer = sha("$name:der".toByteArray())
        tj("trust_domain_id" to ts(name), "root_artifact_id" to ts("ROOT_$name"),
            "root_logical_key_id" to ts(rootLogicalKeyId), "root_key_version_id" to
                ts("$rootLogicalKeyId.${b64(java.util.HexFormat.of().parseHex(rootSpki))}"),
            "root_der_sha256" to ts(rootDer),
            "root_spki_sha256" to ts(rootSpki),
            "purposes" to JsonArray(mutableListOf(ts("VERIFY_$name"))), "status" to ts("CURRENT"),
            "valid_from" to ts("2029-12-31T00:00:00Z"), "valid_until" to ts(validUntil))
    }.toMutableList())
    val rootDerByKeyId = canonicalFixtureRootKeys.entries.associate { (name, rootKeyId) ->
        rootKeyId to sha("$name:der".toByteArray())
    }
    val extraRows = fixtureSharedKeys.entries.map { (keyId, keyPair) ->
        val certDigest = rootDerByKeyId[keyId] ?: if (keyId in fixtureLeafArtifacts) sha(keyId.toByteArray()) else "NONE"
        history(keyId, keyPair, validUntil = validUntil, certDerSha256 = certDigest).objectValue().apply {
            fixtureLeafArtifacts[keyId]?.let { artifact ->
                members["artifact_ids"] = JsonArray(mutableListOf(ts(artifact)))
            }
        }
    }
    val genesis = mapOf("PROJECTION_RP_REGISTRY" to sha("rp-zero".toByteArray()),
        "STATUS_PID_PAIR_SNAPSHOT" to sha("pid-zero".toByteArray()),
        "TRUSTED_TIME_SIGNED_ANCHOR" to sha(anchor0.toByteArray(Charsets.US_ASCII)))
    val binding = BootstrapBinding(horizon, version("synthetic-run-bootstrap-signer", bootstrap),
        bootstrap.public.encoded, sha(CanonicalJson.bytes(roots)), sha("lock".toByteArray()), genesis)
    val body = tj("schema_version" to JsonInteger(1), "profile_id" to ts(horizon.profileId),
        "execution_overlay" to ts(horizon.executionOverlay), "run_id" to ts(horizon.runId),
        "generated_at" to ts(horizon.generatedAt.toString()), "run_start" to ts(horizon.runStart.toString()),
        "expires_at" to ts(horizon.expiresAt.toString()),
        "bootstrap_signer_spki_sha256" to ts(sha(bootstrap.public.encoded)),
        "initial_trust_projection_signer_key_version_id" to ts(version("trust-projection-signer", trust)),
        "trust_roots" to roots,
        "key_history" to JsonArray((listOf(
            history("synthetic-run-bootstrap-signer", bootstrap, validUntil = validUntil),
            history("trust-projection-signer", trust, validUntil = validUntil),
            history("trusted-time-signer", time, validUntil = validUntil),
        ) + extraRows)
            .sortedBy { it.objectValue().members.getValue("logical_key_id").stringValue() }.toMutableList()),
        "initial_monotonic_chain_genesis_digests" to JsonObject(LinkedHashMap(genesis.mapValues { ts(it.value) })))
    return TemporalFixture(CanonicalJson.bytes(body), binding, bootstrap, trust, next, time, anchor0)
}
internal fun withPreparedBootstrapSigner(fixture: TemporalFixture, actualSpki: ByteArray):
    Pair<ByteArray, BootstrapBinding> {
    val public = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(actualSpki)) as ECPublicKey
    val id = "synthetic-run-bootstrap-signer"
    val actualVersion = "$id.${b64(MessageDigest.getInstance("SHA-256").digest(actualSpki))}"
    val body = StrictJson.parse(fixture.payload).objectValue()
    body.members["bootstrap_signer_spki_sha256"] = ts(sha(actualSpki))
    val rows = body.members.getValue("key_history").arrayValue().values
    val row = rows.single { it.objectValue().members.getValue("logical_key_id").stringValue() == id }.objectValue()
    row.members["key_version_id"] = ts(actualVersion)
    row.members["spki_sha256"] = ts(sha(actualSpki))
    row.members["public_jwk"] = tj("kty" to ts("EC"), "crv" to ts("P-256"),
        "x" to ts(b64(scalar32(public.w.affineX))), "y" to ts(b64(scalar32(public.w.affineY))))
    return CanonicalJson.bytes(body) to fixture.binding.copy(signerVersionId = actualVersion,
        signerSpki = actualSpki.clone())
}

/** Binds the digest of a really signed sequence-zero object (and the real key row, when the fixture lists it). */
internal fun withRealGenesis(fixture: TemporalFixture, artefact: GenesisJws.Artefact, spki: ByteArray,
    compact0: String): Pair<ByteArray, BootstrapBinding> {
    val body = StrictJson.parse(fixture.payload).objectValue()
    body.members.getValue("key_history").arrayValue().values.map { it.objectValue() }
        .singleOrNull { it.members.getValue("logical_key_id").stringValue() == artefact.keyId }
        ?.let { replacePublic(it, spki) }
    val digest = sha(compact0.toByteArray(Charsets.US_ASCII))
    body.members.getValue("initial_monotonic_chain_genesis_digests").objectValue().members[artefact.name] = ts(digest)
    return CanonicalJson.bytes(body) to fixture.binding.copy(
        sequenceZeroDigests = fixture.binding.sequenceZeroDigests + (artefact.name to digest))
}

internal fun withPreparedTrustSigner(fixture: TemporalFixture, actualSpki: ByteArray): TemporalFixture {
    val body = StrictJson.parse(fixture.payload).objectValue()
    val id = "trust-projection-signer"
    val version = "$id.${b64(MessageDigest.getInstance("SHA-256").digest(actualSpki))}"
    val row = body.members.getValue("key_history").arrayValue().values.single {
        it.objectValue().members.getValue("logical_key_id").stringValue() == id
    }.objectValue()
    replacePublic(row, actualSpki)
    body.members["initial_trust_projection_signer_key_version_id"] = ts(version)
    return fixture.copy(payload = CanonicalJson.bytes(body))
}

internal fun replacePublic(row: JsonObject, actualSpki: ByteArray) {
    val id = row.members.getValue("logical_key_id").stringValue()
    val public = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(actualSpki)) as ECPublicKey
    row.members["key_version_id"] =
        ts("$id.${b64(MessageDigest.getInstance("SHA-256").digest(actualSpki))}")
    row.members["spki_sha256"] = ts(sha(actualSpki))
    row.members["public_jwk"] = tj("kty" to ts("EC"), "crv" to ts("P-256"),
        "x" to ts(b64(scalar32(public.w.affineX))), "y" to ts(b64(scalar32(public.w.affineY))))
}

internal fun initialProjection(fixture: TemporalFixture, bootstrapJws: String,
    nextSpki: ByteArray = fixture.nextKey.public.encoded,
    issuedStamp: (Instant) -> String = { it.toString() }, expiresStamp: (Instant) -> String = { it.toString() },
    retiredStamp: (Instant) -> String = { it.toString() },
    tokenSigner: ((ByteArray) -> ByteArray)? = null): String {
    val bootstrap = StrictJson.parse(fixture.payload).objectValue()
    val roots = bootstrap.members.getValue("trust_roots").arrayValue().values
    val oldHistory = bootstrap.members.getValue("key_history").arrayValue().values
    val domains = JsonArray(roots.map { root ->
        val fields = LinkedHashMap(root.objectValue().members)
        val templates = trustLeaves.getValue(fields.getValue("trust_domain_id").stringValue())
        fields["leaf_records"] = JsonArray(templates.map { (artifact, keyId, purpose) ->
            val key = oldHistory.map(JsonValue::objectValue).single { it.members["logical_key_id"] == ts(keyId) }
            tj("artifact_id" to ts(artifact), "logical_key_id" to ts(keyId), "purpose" to ts(purpose),
                "key_version_id" to key.members.getValue("key_version_id"),
                "leaf_der_sha256" to key.members.getValue("certificate_der_sha256"),
                "leaf_spki_sha256" to key.members.getValue("spki_sha256"),
                "issuer_root_der_sha256" to fields.getValue("root_der_sha256"),
                "not_before" to key.members.getValue("valid_from"),
                "not_after" to key.members.getValue("valid_until"), "status" to ts("CURRENT"))
        }.toMutableList())
        JsonObject(fields)
    }.toMutableList())

    val history = mutableListOf<JsonValue>()
    oldHistory.forEach { item ->
        val fields = LinkedHashMap(item.objectValue().members)
        if (fields.getValue("logical_key_id").stringValue() == "synthetic-run-bootstrap-signer") {
            fields["state"] = ts("RETIRED_VALIDATION_ONLY")
            fields["signing_not_after"] = ts(retiredStamp(fixture.binding.horizon.generatedAt.plusSeconds(1)))
        }
        if (fields.getValue("logical_key_id").stringValue() == "trust-projection-signer") {
            fields["signing_not_after"] = ts(fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS).toString())
        }
        history += JsonObject(fields)
    }
    val nextFields = LinkedHashMap(history(
        "trust-projection-signer",
        fixture.nextKey,
        validUntil = fixture.binding.horizon.expiresAt.plus(31, ChronoUnit.DAYS).toString(),
    ).objectValue().members)
    nextFields["state"] = ts("NEXT")
    nextFields["activation_sequence"] = JsonInteger(2)
    nextFields["signing_not_before"] = ts(fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS).toString())
    nextFields["signing_not_after"] = ts(fixture.binding.horizon.expiresAt.toString())
    val nextRow = JsonObject(nextFields)
    replacePublic(nextRow, nextSpki)
    history += nextRow
    history.sortWith(compareBy({ it.objectValue().members.getValue("logical_key_id").stringValue() },
        { it.objectValue().members.getValue("activation_sequence").integerValue() }))
    val content = tj("schema_version" to JsonInteger(1), "profile_id" to ts(fixture.binding.horizon.profileId),
        "run_id" to ts(fixture.binding.horizon.runId),
        "bootstrap_digest" to ts(sha(bootstrapJws.toByteArray(Charsets.US_ASCII))),
        "trust_domains" to domains, "key_history" to JsonArray(history),
        "final_teardown_publication" to ts("NONE"))
    val envelope = tj("profile_id" to ts(fixture.binding.horizon.profileId),
        "run_id" to ts(fixture.binding.horizon.runId), "sequence" to JsonInteger(0),
        "issued_at" to ts(issuedStamp(fixture.binding.horizon.runStart)),
        "expires_at" to ts(expiresStamp(fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS))),
        "previous_digest" to ts("0".repeat(64)), "payload_digest" to ts(sha(CanonicalJson.bytes(content))),
        "payload" to content)
    val header = tj("alg" to ts("ES256"),
        "kid" to bootstrap.members.getValue("initial_trust_projection_signer_key_version_id"),
        "typ" to ts("application/vnd.bg-open-wallet.trust-projection.v1+jws"))
    val input = b64(CanonicalJson.bytes(header)) + "." + b64(CanonicalJson.bytes(envelope))
    val signature = tokenSigner?.let { RunBootstrapJws.derToJose(it(input.toByteArray(Charsets.US_ASCII))) }
        ?: Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(fixture.currentTrustKey.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
    val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val s = BigInteger(1, signature.copyOfRange(32, 64))
    val low = signature.copyOfRange(0, 32) + scalar32(minOf(s, order.subtract(s)))
    return "$input.${b64(low)}"
}
private fun signedReference(fixture: TemporalFixture, digest: String, expiry: Instant?,
    releaseHistory: Boolean, key: KeyPair = fixture.currentTrustKey): String {
    val kid = version("trust-projection-signer", key)
    val header = tj("alg" to ts("ES256"), "kid" to ts(kid),
        "typ" to ts("application/vnd.bg-open-wallet.ops-keys-reference.v1+jws"))
    val payload = tj("schema_version" to JsonInteger(1), "profile_id" to ts(fixture.binding.horizon.profileId),
        "run_id" to ts(fixture.binding.horizon.runId), "artefact_id" to ts("PROJECTION_TRUST"),
        "artefact_digest_sha256" to ts(digest), "key_version_id" to ts(kid),
        "expires_at" to (expiry?.toString()?.let(::ts) ?: JsonNull),
        "release_history" to JsonBoolean(releaseHistory))
    val input = b64(CanonicalJson.bytes(header)) + "." + b64(CanonicalJson.bytes(payload))
    val raw = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
    }
    val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    return "$input.${b64(raw.copyOfRange(0, 32) + scalar32(minOf(s, order.subtract(s))))}"
}
/** A reference proof signed by the real token key through the broker, in JOSE form. */
internal fun tokenReference(fixture: TemporalFixture, kid: String, digest: String, expiry: Instant?,
    releaseHistory: Boolean, sign: (ByteArray) -> ByteArray): String {
    val header = tj("alg" to ts("ES256"), "kid" to ts(kid),
        "typ" to ts("application/vnd.bg-open-wallet.ops-keys-reference.v1+jws"))
    val payload = tj("schema_version" to JsonInteger(1), "profile_id" to ts(fixture.binding.horizon.profileId),
        "run_id" to ts(fixture.binding.horizon.runId), "artefact_id" to ts("PROJECTION_TRUST"),
        "artefact_digest_sha256" to ts(digest), "key_version_id" to ts(kid),
        "expires_at" to (expiry?.toString()?.let(::ts) ?: JsonNull),
        "release_history" to JsonBoolean(releaseHistory))
    val input = b64(CanonicalJson.bytes(header)) + "." + b64(CanonicalJson.bytes(payload))
    return "$input.${b64(RunBootstrapJws.derToJose(sign(input.toByteArray(Charsets.US_ASCII))))}"
}
private fun refuse(expected: KeyBrokerRefusalReason, call: () -> Unit) {
    val failure = runCatching(call).exceptionOrNull() as? KeyBrokerRefusalException
    check(failure?.reason == expected) { "expected $expected, got $failure" }
}

/** These controlled keys and the injected clock never become live provider-registry inputs. */
internal fun temporalNonLiveContractTest() {
    val fixture = temporalFixture()
    val now = arrayOf(fixture.binding.horizon.generatedAt)
    val compact = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
        Signature.getInstance("SHA256withECDSA").run {
            initSign(fixture.key.private); update(message); sign()
        }
    }
    check(RunBootstrapJws.verify(compact, fixture.binding).contentEquals(fixture.payload))
    check(runCatching { RunBootstrapJws.verify(compact,
        fixture.binding.copy(signerSpki = keypair().public.encoded)) }.isFailure)
    check(runCatching { fixture.binding.horizon.copy(expiresAt =
        fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS)).validate() }.isFailure)
    val root = Files.createTempDirectory("bgow-temporal-contract-")
    try {
        val epoch = fixture.binding.horizon.generatedAt
        fun state(name: String) = TemporalRunState(root.resolve(name), fixture.binding.horizon.runId, name,
            { now[0] }, { ChronoUnit.NANOS.between(epoch, now[0]) })
        val bootstrap = state("trust-bootstrap")
        val trust = state("trust")
        for (item in listOf(bootstrap, trust)) {
            item.prepareProspective(fixture.binding.horizon, fixture.binding.lockSha256)
            item.bindBootstrapInputs(fixture.binding)
            refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) {
                item.prepareProspective(fixture.binding.horizon, fixture.binding.lockSha256)
            }
        }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { trust.requireVerifiedRun() }
        now[0] = fixture.binding.horizon.generatedAt.plusNanos(250_000_000)
        bootstrap.beginBootstrapSigning()
        bootstrap.commitBootstrapJws(compact)
        // The one-use bootstrap signature cannot be authorised a second time once the JWS is written.
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { bootstrap.beginBootstrapSigning() }
        check(state("trust-bootstrap").phase() == TemporalPhase.SIGNED)
        now[0] = fixture.binding.horizon.generatedAt.plusSeconds(1)
        bootstrap.beginBootstrapRetirement(compact)
        bootstrap.finishBootstrapRetirement()
        trust.acceptSignedBootstrap(compact)
        val resumed = state("trust")
        resumed.requireVerifiedRun()
        val version = version("trust-projection-signer", fixture.nextKey)
        val maxExpiry = now[0].plusSeconds(60)
        val currentVersion = version("trust-projection-signer", fixture.currentTrustKey)
        val first = signedReference(fixture, "a".repeat(64), now[0].plusSeconds(30), false)
        val second = signedReference(fixture, "b".repeat(64), maxExpiry, false)
        for (proof in listOf(first, second)) {
            val verified = ReferenceProof.verify(proof, compact, fixture.binding, null, null)
            check(verified.keyVersionId == currentVersion && verified.artefactId == "PROJECTION_TRUST")
            resumed.retainReference(verified.keyVersionId, verified.artefactDigest,
                verified.expiry, verified.releaseHistory)
        }
        check(resumed.retained(currentVersion)?.maxExpiry == maxExpiry)
        check(state("trust").retained(currentVersion)?.maxExpiry == maxExpiry)
        // Row 05: a later but SHORTER reference never lowers the horizon; the longest referenced expiry stays authoritative.
        val shorterExpiry = now[0].plusSeconds(45)
        val shorter = signedReference(fixture, "c".repeat(64), shorterExpiry, false)
        ReferenceProof.verify(shorter, compact, fixture.binding, null, null).let {
            resumed.retainReference(it.keyVersionId, it.artefactDigest, it.expiry, it.releaseHistory)
        }
        check(resumed.retained(currentVersion)?.maxExpiry == maxExpiry)
        check(state("trust").retained(currentVersion)?.maxExpiry == maxExpiry)
        now[0] = shorterExpiry.plusSeconds(1)
        refuse(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { resumed.requireReferenceExpired(currentVersion) }
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) {
            resumed.retainReference(currentVersion, "a".repeat(64), maxExpiry, false)
        }
        refuse(KeyBrokerRefusalReason.INVALID_REFERENCE) {
            resumed.retainReference(currentVersion, "not-a-digest", maxExpiry, false)
        }
        check(runCatching { ReferenceProof.verify(first, compact,
            fixture.binding.copy(horizon = fixture.binding.horizon.copy(runId = "foreign")), null, null) }.isFailure)
        refuse(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { resumed.requireReferenceExpired(currentVersion) }
        now[0] = maxExpiry
        resumed.requireReferenceExpired(currentVersion)
        val release = signedReference(fixture, "f".repeat(64), null, true)
        ReferenceProof.verify(release, compact, fixture.binding, null, null).let {
            resumed.retainReference(it.keyVersionId, it.artefactDigest, it.expiry, it.releaseHistory)
        }
        check(resumed.retained(currentVersion)?.indefiniteRelease == true)
        check(state("trust").retained(currentVersion)?.indefiniteRelease == true)
        refuse(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { resumed.requireReferenceExpired(currentVersion) }
        // Row 06: an ordinary reference after the release one never clears the indefinite flag.
        val ordinary = signedReference(fixture, "d".repeat(64), now[0].plusSeconds(30), false)
        ReferenceProof.verify(ordinary, compact, fixture.binding, null, null).let {
            resumed.retainReference(it.keyVersionId, it.artefactDigest, it.expiry, it.releaseHistory)
        }
        check(resumed.retained(currentVersion)?.indefiniteRelease == true)
        check(state("trust").retained(currentVersion)?.indefiniteRelease == true)
        now[0] = now[0].plusSeconds(31)
        refuse(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { resumed.requireReferenceExpired(currentVersion) }
        resumed.beginNextStaging()
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) {
            resumed.finishNextStaging("trust-projection-signer.unknown", fixture.nextKey.public.encoded)
        }
        resumed.finishNextStaging(version, fixture.nextKey.public.encoded)
        check(state("trust").nextVersionId() == version)
        // Time authority: only a signed anchor from the bootstrap-listed signer, never the clock.
        val horizon = fixture.binding.horizon
        now[0] = horizon.runStart.minusSeconds(1)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { resumed.acceptTimeAnchor(fixture.anchor0) }
        now[0] = horizon.runStart.plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            resumed.requireOrdinaryPrivateUse("trust-projection-signer")
        }
        val forged = timeAnchor(fixture, 0, horizon.runStart, exactExpiry(horizon.runStart), null,
            key = keypair())
        val gap = timeAnchor(fixture, 1, horizon.runStart, exactExpiry(horizon.runStart), fixture.anchor0)
        val foreignSequenceZero = timeAnchor(fixture, 0, horizon.runStart, exactExpiry(horizon.runStart), null)
        for (bad in listOf(forged, gap, foreignSequenceZero)) {
            refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { resumed.acceptTimeAnchor(bad) }
        }
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { bootstrap.acceptTimeAnchor(fixture.anchor0) }
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            resumed.requireOrdinaryPrivateUse("trust-projection-signer")
        }
        resumed.acceptTimeAnchor(fixture.anchor0)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { resumed.acceptTimeAnchor(fixture.anchor0) }
        // A chain-valid successor signed by the wrong key is refused by the signature alone.
        val wrongKeySuccessor = timeAnchor(fixture, 1, horizon.runStart.plusSeconds(1),
            exactExpiry(horizon.runStart.plusSeconds(1)), fixture.anchor0, key = keypair())
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { resumed.acceptTimeAnchor(wrongKeySuccessor) }
        // The accepted head is durable, but the time seed is not: a restart cannot be re-seeded by the old head.
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { state("trust").acceptTimeAnchor(fixture.anchor0) }
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            state("trust").requireOrdinaryPrivateUse("trust-projection-signer")
        }
        resumed.requireOrdinaryPrivateUse("trust-projection-signer")
        val projection = initialProjection(fixture, compact)
        val projectionDigest = TrustProjectionJws.verifyInitial(projection, fixture.binding, compact,
            version("trust-projection-signer", fixture.currentTrustKey), fixture.currentTrustKey.public.encoded,
            version, fixture.nextKey.public.encoded)
        // RFC3339 UTC seconds only: the same projection with a fractional second is refused, whichever ONE of the
        // three timestamps carries it (issued_at, expires_at, the retired bootstrap row's signing_not_after).
        val fraction = { at: Instant -> at.toString().removeSuffix("Z") + ".000Z" }
        for (lax in listOf(initialProjection(fixture, compact, issuedStamp = fraction),
            initialProjection(fixture, compact, expiresStamp = fraction),
            initialProjection(fixture, compact, retiredStamp = fraction))) {
            check(runCatching {
                TrustProjectionJws.verifyInitial(lax, fixture.binding, compact,
                    version("trust-projection-signer", fixture.currentTrustKey), fixture.currentTrustKey.public.encoded,
                    version, fixture.nextKey.public.encoded)
            }.isFailure) { "a fractional-second trust projection timestamp was accepted" }
        }
        resumed.recordInitialProjection(projectionDigest, TrustProjectionJws.nextFingerprint(projection, version))
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { resumed.beginCutover(version) }
        now[0] = fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS).plusNanos(250_000_000)
        // The first anchor is stale by now: a clock that says "exact boundary" cannot authorize cutover.
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { resumed.beginCutover(version) }
        val boundary = fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS)
        val anchor1 = timeAnchor(fixture, 1, boundary, exactExpiry(boundary), fixture.anchor0)
        resumed.acceptTimeAnchor(anchor1)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            resumed.beginCutover("trust-projection-signer.unknown")
        }
        resumed.beginCutover(version)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            state("trust").requireVerifiedRun()
        }
        resumed.finishCutover()
        val rotationInput = trustProjectionSuccessor(projection, version, boundary, final = false)
        val rotationSignature = resumed.signTrustProjection(rotationInput, version) {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(fixture.nextKey.private)
                update(rotationInput)
                sign()
            }
        }
        val rotation = "${rotationInput.toString(Charsets.US_ASCII)}.${b64(RunBootstrapJws.derToJose(rotationSignature))}"
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { resumed.beginCutover(version) }
        now[0] = fixture.binding.horizon.runStart.plus(24, ChronoUnit.HOURS).plusSeconds(1)
        val successorExpiry = now[0].plusSeconds(30)
        val nextProof = signedReference(fixture, "7".repeat(64), successorExpiry, false, fixture.nextKey)
        val verifiedNext = ReferenceProof.verify(nextProof, compact, fixture.binding,
            version, fixture.nextKey.public.encoded)
        check(verifiedNext.keyVersionId == version)
        check(runCatching { ReferenceProof.verify(nextProof, compact, fixture.binding,
            version, keypair().public.encoded) }.isFailure)
        resumed.retainReference(version, verifiedNext.artefactDigest, verifiedNext.expiry, false)
        now[0] = now[0].plusSeconds(31)
        resumed.requireReferenceExpired(version)
        refuse(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { resumed.requireReferenceExpired(currentVersion) }
        now[0] = fixture.binding.horizon.expiresAt.plusNanos(250_000_000)
        // The single final head at the exact teardown: issued_at = teardown, expires_at = teardown + 31 d.
        val anchor2 = timeAnchor(fixture, 2, fixture.binding.horizon.expiresAt,
            finalHeadExpiry(fixture.binding.horizon.expiresAt), anchor1)
        val finalInput = trustProjectionSuccessor(rotation, version, fixture.binding.horizon.expiresAt, final = true)
        // The final operation is exact-second only: on a copy of the persisted state, one second later, it is refused
        // and burns nothing (the real state below still reserves at the exact second).
        val lateRoot = Files.createTempDirectory("bgow-temporal-contract-late-")
        try {
            val source = root.resolve("trust")
            Files.walk(source).use { paths ->
                paths.forEach { path ->
                    Files.copy(path, lateRoot.resolve("trust").resolve(source.relativize(path).toString()),
                        java.nio.file.StandardCopyOption.COPY_ATTRIBUTES)
                }
            }
            val lateNow = arrayOf(now[0])
            val late = TemporalRunState(lateRoot.resolve("trust"), fixture.binding.horizon.runId, "trust",
                { lateNow[0] }, { ChronoUnit.NANOS.between(epoch, lateNow[0]) })
            late.acceptTimeAnchor(anchor2)
            lateNow[0] = lateNow[0].plusSeconds(1)
            refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
                late.validateAndReserveFinalOperation("trust-projection-signer", version, "c".repeat(64), finalInput)
            }
        } finally { lateRoot.toFile().deleteRecursively() }
        resumed.acceptTimeAnchor(anchor2)
        resumed.validateAndReserveFinalOperation("trust-projection-signer", version, "c".repeat(64), finalInput)
        resumed.sealFinalSet("d".repeat(64))
        check(state("trust").phase() == TemporalPhase.SEALED)
        refuse(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            state("trust").requireOrdinaryPrivateUse("trust-projection-signer")
        }
        // Nothing follows the sealed run's final head, not even a chain-valid, exactly valid successor.
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) {
            state("trust").acceptTimeAnchor(timeAnchor(fixture, 3, fixture.binding.horizon.expiresAt.plusSeconds(1),
                exactExpiry(fixture.binding.horizon.expiresAt.plusSeconds(1)), anchor2))
        }
        println("NON_LIVE_CONTRACT_ONLY temporal JWS/restart/reference/NEXT/cutover/seal passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** No request carries time: a wall step or a rollback below durable state refuses without change. */
internal fun temporalTrustedClockTest() {
    val wall = arrayOf(Instant.parse("2030-01-01T00:00:00Z"))
    val nanos = longArrayOf(0)
    val clock = MonotonicTrustedClock({ wall[0] }, { nanos[0] })
    nanos[0] = 2_000_000_000
    wall[0] = wall[0].plusSeconds(2)
    check(clock.now() == Instant.parse("2030-01-01T00:00:02Z"))
    wall[0] = wall[0].plusSeconds(5)
    refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { clock.now() }
    val fixture = temporalFixture()
    val now = arrayOf(fixture.binding.horizon.generatedAt.minusSeconds(5))
    val root = Files.createTempDirectory("bgow-temporal-clock-")
    try {
        fun state() = TemporalRunState(root, fixture.binding.horizon.runId, "trust", { now[0] })
        state().prepareProspective(fixture.binding.horizon, fixture.binding.lockSha256)
        now[0] = now[0].minusSeconds(1)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { state().bindBootstrapInputs(fixture.binding) }
        check(state().phase() == TemporalPhase.PREPARED)
        now[0] = now[0].plusSeconds(1)
        state().bindBootstrapInputs(fixture.binding)
        check(state().phase() == TemporalPhase.BOUND)
        println("NON_LIVE_CONTRACT_ONLY trusted clock step/rollback refusal passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** Final operation on domain=trust requires CUTOVER; VERIFIED and NEXT must be refused. */
internal fun temporalTrustFinalRequiresCutoverTest() {
    val fixture = temporalFixture()
    val horizon = fixture.binding.horizon
    val compact = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
        Signature.getInstance("SHA256withECDSA").run {
            initSign(fixture.key.private); update(message); sign()
        }
    }
    val epoch = horizon.generatedAt.minusSeconds(10)
    val root = Files.createTempDirectory("bgow-temporal-trust-final-cutover-")
    try {
        // 1. domain=trust in VERIFIED phase at exact expiresAt must refuse reserveFinalOperation.
        val verifiedNow = arrayOf(horizon.generatedAt)
        val verifiedTrust = TemporalRunState(
            root.resolve("trust-verified"), horizon.runId, "trust",
            { verifiedNow[0] }, { ChronoUnit.NANOS.between(epoch, verifiedNow[0]) },
        )
        verifiedTrust.prepareProspective(horizon, fixture.binding.lockSha256)
        verifiedTrust.bindBootstrapInputs(fixture.binding)
        verifiedTrust.acceptSignedBootstrap(compact)
        check(verifiedTrust.phase() == TemporalPhase.VERIFIED)
        verifiedNow[0] = horizon.runStart.plusNanos(250_000_000)
        verifiedTrust.acceptTimeAnchor(fixture.anchor0)
        verifiedNow[0] = horizon.expiresAt.plusNanos(250_000_000)
        val anchorFinalFromVerified = timeAnchor(
            fixture, 1, horizon.expiresAt, finalHeadExpiry(horizon.expiresAt), fixture.anchor0,
        )
        verifiedTrust.acceptTimeAnchor(anchorFinalFromVerified)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            verifiedTrust.validateAndReserveFinalOperation("trust-projection-signer", "", "c".repeat(64))
        }
        check(verifiedTrust.phase() == TemporalPhase.VERIFIED)

        // 2. domain=trust in NEXT phase (without cutover) at exact expiresAt must refuse reserveFinalOperation.
        val nextNow = arrayOf(horizon.generatedAt)
        val nextTrust = TemporalRunState(
            root.resolve("trust-next"), horizon.runId, "trust",
            { nextNow[0] }, { ChronoUnit.NANOS.between(epoch, nextNow[0]) },
        )
        nextTrust.prepareProspective(horizon, fixture.binding.lockSha256)
        nextTrust.bindBootstrapInputs(fixture.binding)
        nextTrust.acceptSignedBootstrap(compact)
        nextTrust.beginNextStaging()
        nextTrust.finishNextStaging(
            version("trust-projection-signer", fixture.nextKey),
            fixture.nextKey.public.encoded,
        )
        check(nextTrust.phase() == TemporalPhase.NEXT)
        nextNow[0] = horizon.runStart.plusNanos(250_000_000)
        nextTrust.acceptTimeAnchor(fixture.anchor0)
        nextNow[0] = horizon.expiresAt.plusNanos(250_000_000)
        val anchorFinalFromNext = timeAnchor(
            fixture, 1, horizon.expiresAt, finalHeadExpiry(horizon.expiresAt), fixture.anchor0,
        )
        nextTrust.acceptTimeAnchor(anchorFinalFromNext)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            nextTrust.validateAndReserveFinalOperation("trust-projection-signer", "", "c".repeat(64))
        }
        check(nextTrust.phase() == TemporalPhase.NEXT)

        // 3. Non-cutover domain (trusted-time) still reserves its final operation from VERIFIED.
        val timeNow = arrayOf(horizon.generatedAt)
        val trustedTime = TemporalRunState(
            root.resolve("trusted-time-verified"), horizon.runId, "trusted-time",
            { timeNow[0] }, { ChronoUnit.NANOS.between(epoch, timeNow[0]) },
        )
        trustedTime.prepareProspective(horizon, fixture.binding.lockSha256)
        trustedTime.bindBootstrapInputs(fixture.binding)
        trustedTime.acceptSignedBootstrap(compact)
        timeNow[0] = horizon.runStart.plusNanos(250_000_000)
        trustedTime.acceptTimeAnchor(fixture.anchor0)
        val preFinal = horizon.expiresAt.minusSeconds(1)
        timeNow[0] = preFinal
        val predecessor = timeAnchor(fixture, 1, preFinal, exactExpiry(preFinal), fixture.anchor0)
        trustedTime.acceptTimeAnchor(predecessor)
        timeNow[0] = horizon.expiresAt.plusNanos(250_000_000)
        val input = timeAnchor(fixture, 2, horizon.expiresAt, finalHeadExpiry(horizon.expiresAt), predecessor)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        trustedTime.validateAndReserveFinalOperation("trusted-time-signer",
            version("trusted-time-signer", fixture.timeKey), "c".repeat(64), input)
        check(trustedTime.phase() == TemporalPhase.FINAL_PENDING)
        println("NON_LIVE_CONTRACT_ONLY trust final operation requires CUTOVER passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

internal fun genesisPayload(fixture: TemporalFixture, artefact: GenesisJws.Artefact,
    edit: (LinkedHashMap<String, JsonValue>) -> Unit = {}): ByteArray {
    val h = fixture.binding.horizon
    val fields = linkedMapOf<String, JsonValue>("profile_id" to ts(h.profileId), "run_id" to ts(h.runId),
        "sequence" to JsonInteger(0), "issued_at" to ts(h.runStart.toString()),
        "expires_at" to ts(exactExpiry(h.runStart).toString()), "previous_digest" to ts("0".repeat(64)))
    when (artefact) {
        GenesisJws.Artefact.PROJECTION_RP_REGISTRY -> {
            val inner = tj("rows" to JsonArray(mutableListOf<JsonValue>()))
            fields["payload"] = inner
            fields["payload_digest"] = ts(sha(CanonicalJson.bytes(inner)))
        }
        GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT -> {
            fields["pid_mdoc_lists"] = JsonArray(mutableListOf<JsonValue>())
            fields["pid_sd_jwt_vc_lists"] = JsonArray(mutableListOf<JsonValue>())
        }
        else -> Unit
    }
    edit(fields)
    return CanonicalJson.bytes(JsonObject(fields))
}

private fun timeSigner(fixture: TemporalFixture) = { input: ByteArray -> Signature.getInstance("SHA256withECDSA").run {
    initSign(fixture.timeKey.private); update(input); sign() } }

/** The bootstrap listing the time signer's key row with an explicit signing interval (deferred-page predicate). */
private fun withTimeSignerWindow(fixture: TemporalFixture, from: Instant, until: Instant): Pair<ByteArray, String> {
    val body = StrictJson.parse(fixture.payload).objectValue()
    val row = body.members.getValue("key_history").arrayValue().values.map { it.objectValue() }
        .single { it.members.getValue("logical_key_id").stringValue() == "trusted-time-signer" }
    for (name in listOf("valid_from", "signing_not_before")) row.members[name] = ts(from.toString())
    for (name in listOf("valid_until", "signing_not_after")) row.members[name] = ts(until.toString())
    val payload = CanonicalJson.bytes(body)
    return payload to RunBootstrapJws.sign(payload, fixture.binding) { message ->
        Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
    }
}

/** F1: sequence-zero objects come from the run keys before the horizon exists; F2: restart catch-up. */
internal fun temporalGenesisAndCatchUpTest() {
    val fixture = temporalFixture(java.time.Duration.ofDays(5))
    val h = fixture.binding.horizon
    val signer = timeSigner(fixture)
    for (artefact in GenesisJws.Artefact.entries) {
        val kid = "${artefact.keyId}.x"
        val jws = GenesisJws.sign(artefact, kid, genesisPayload(fixture, artefact), h, signer)
        check(jws.split('.').size == 3)
        val bad = listOf<(LinkedHashMap<String, JsonValue>) -> Unit>(
            { it["sequence"] = JsonInteger(1) }, { it["issued_at"] = ts(h.runStart.plusSeconds(1).toString()) },
            { it["run_id"] = ts("another-run") }, { it["previous_digest"] = ts("1".repeat(64)) },
            { it["extra"] = ts("x") },
        )
        for (edit in bad) refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            GenesisJws.sign(artefact, kid, genesisPayload(fixture, artefact, edit), h, signer)
        }
    }
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
        GenesisJws.sign(GenesisJws.Artefact.PROJECTION_RP_REGISTRY, "k", genesisPayload(fixture,
            GenesisJws.Artefact.PROJECTION_RP_REGISTRY) { it["payload_digest"] = ts("2".repeat(64)) }, h, signer)
    }
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
        GenesisJws.sign(GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT, "k", genesisPayload(fixture,
            GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT) {
                it["pid_mdoc_lists"] = JsonArray(mutableListOf(tj("uri" to ts("u"), "extra" to ts("x"))))
            }, h, signer)
    }
    val oversized = genesisPayload(fixture, GenesisJws.Artefact.PROJECTION_RP_REGISTRY) { fields ->
        val inner = tj("rows" to ts("x".repeat(200_000)))
        fields["payload"] = inner
        fields["payload_digest"] = ts(sha(CanonicalJson.bytes(inner)))
    }
    check(oversized.size < 262_144)
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
        GenesisJws.sign(GenesisJws.Artefact.PROJECTION_RP_REGISTRY, "k", oversized, h) {
            error("oversized encoded genesis reached the private operation")
        }
    }
    // list_row_order URI_UTF8_LEXICOGRAPHIC_ASCENDING_UNIQUE: UTF-8 byte order (U+FF5E < U+10000 there,
    // the reverse of UTF-16 code-unit order), unique, well-formed rows.
    fun pid(vararg rows: Pair<String, String>) = { fields: LinkedHashMap<String, JsonValue> ->
        fields["pid_mdoc_lists"] = JsonArray(rows.map<Pair<String, String>, JsonValue> { (uri, hash) ->
            tj("uri" to ts(uri), "compact_jws_sha256" to ts(hash)) }.toMutableList())
    }
    val hash = "ab".repeat(32)
    GenesisJws.sign(GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT, "k", genesisPayload(fixture,
        GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT, pid("https://a/1" to hash, "https://a/2" to hash,
            "\uFF5E" to hash, "\uD800\uDC00" to hash)), h, signer)
    for (rows in listOf(
        arrayOf("\uD800\uDC00" to hash, "\uFF5E" to hash), arrayOf("https://a/2" to hash, "https://a/1" to hash),
        arrayOf("https://a/1" to hash, "https://a/1" to hash), arrayOf("" to hash),
        arrayOf("https://a/1" to "NOT-A-DIGEST"))) {
        refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            GenesisJws.sign(GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT, "k", genesisPayload(fixture,
                GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT, pid(*rows)), h, signer)
        }
    }
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) { GenesisJws.artefact("TRUST_SYNTHETIC_RUN_BOOTSTRAP") }
    // hostile nesting is a refusal, never a stack overflow: 64 levels parse, 65 do not
    check(runCatching { StrictJson.parse(("[".repeat(64) + "]".repeat(64)).toByteArray()) }.isSuccess)
    check(runCatching { StrictJson.parse(("[".repeat(65) + "]".repeat(65)).toByteArray()) }.isFailure)
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
        GenesisJws.sign(GenesisJws.Artefact.TRUSTED_TIME_SIGNED_ANCHOR, "k", "[".repeat(100_000).toByteArray(), h, signer)
    }
    refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
        GenesisJws.sign(GenesisJws.Artefact.TRUSTED_TIME_SIGNED_ANCHOR, "k",
            genesisPayload(fixture, GenesisJws.Artefact.TRUSTED_TIME_SIGNED_ANCHOR).let { it + byteArrayOf(32) },
            h, signer)
    }

    val root = Files.createTempDirectory("bgow-temporal-genesis-")
    try {
        val now = arrayOf(h.generatedAt.minusSeconds(5))
        val epoch = h.generatedAt
        fun state(name: String, clock: Array<Instant> = now) = TemporalRunState(root.resolve(name), h.runId, name,
            { clock[0] }, { ChronoUnit.NANOS.between(epoch, clock[0]) })
        // one use, pending burns, and the bootstrap may bind only what was really signed
        val one = state("one")
        one.prepareProspective(h, fixture.binding.lockSha256)
        one.beginGenesis("TRUSTED_TIME_SIGNED_ANCHOR")
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { one.beginGenesis("TRUSTED_TIME_SIGNED_ANCHOR") }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { one.bindBootstrapInputs(fixture.binding) }
        check(state("one").phase() == TemporalPhase.PREPARED)
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { state("one").beginGenesis("TRUSTED_TIME_SIGNED_ANCHOR") }
        one.commitGenesis("TRUSTED_TIME_SIGNED_ANCHOR", "not-the-bound-anchor")
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { one.bindBootstrapInputs(fixture.binding) }
        val two = state("two")
        two.prepareProspective(h, fixture.binding.lockSha256)
        two.beginGenesis("TRUSTED_TIME_SIGNED_ANCHOR")
        two.commitGenesis("TRUSTED_TIME_SIGNED_ANCHOR", fixture.anchor0)
        two.bindBootstrapInputs(fixture.binding)
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { two.beginGenesis("PROJECTION_RP_REGISTRY") }
        val late = state("late")
        late.prepareProspective(h, fixture.binding.lockSha256)
        now[0] = h.generatedAt.plusSeconds(1)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { late.beginGenesis("TRUSTED_TIME_SIGNED_ANCHOR") }

        // F2: catch-up after a restart that missed several links. Exactly-24h validity means the intermediate
        // links are already expired at the wall time when their spacing exceeds a day.
        val clock = arrayOf(h.generatedAt)
        val bootstrap = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
        }
        fun verified(name: String): TemporalRunState = state(name, clock).also {
            it.prepareProspective(h, fixture.binding.lockSha256); it.bindBootstrapInputs(fixture.binding)
            it.acceptSignedBootstrap(bootstrap)
        }
        fun at(hours: Long): Instant = h.runStart.plus(hours, ChronoUnit.HOURS)
        fun chain(from: String, range: LongRange): List<String> {
            val out = mutableListOf(from)
            for (n in range) out += timeAnchor(fixture, n, at(n * 25), exactExpiry(at(n * 25)), out.last())
            return out
        }
        val links = chain(fixture.anchor0, 1L..3L)
        val catchUp = verified("catchup")
        clock[0] = at(75).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { catchUp.acceptTimeChain(emptyList()) }
        // Restart recovery is ONE complete chain, bounded by the longest legal chain (2 882 links) and 4 MiB, not by the
        // publisher's page size of 120: 121 links pass the bound (and fail on their content), one more than the
        // longest legal chain and too many bytes are refused before any link is examined.
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { catchUp.acceptTimeChain(List(121) { fixture.anchor0 }) }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { catchUp.acceptTimeChain(List(2_882) { fixture.anchor0 }) }
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { catchUp.acceptTimeChain(List(2_883) { fixture.anchor0 }) }
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { catchUp.acceptTimeChain(List(3) { "A".repeat(1_500_000) }) }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { catchUp.acceptTimeChain(links.drop(1)) }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { catchUp.acceptTimeChain(listOf(links[0], links[2])) }
        // a stale final link is expired (24 h passed), which is refused as missing time authority ...
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { catchUp.acceptTimeChain(links.take(3)) }
        // ... and an unexpired but older-than-skew final link as a missed exact time
        clock[0] = at(50).plusSeconds(600)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { catchUp.acceptTimeChain(links.take(3)) }
        clock[0] = at(75).plusNanos(250_000_000)
        val wrong = timeAnchor(fixture, 2, at(50), exactExpiry(at(50)), links[1], key = keypair())
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            catchUp.acceptTimeChain(listOf(links[0], links[1], wrong, links[3]))
        }
        // a wrong previous_digest deep in a multi-link chain (validly signed, exactly valid) breaks it as well
        val badPrevious = timeAnchor(fixture, 2, at(50), exactExpiry(at(50)), links[0])
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            catchUp.acceptTimeChain(listOf(links[0], links[1], badPrevious, links[3]))
        }
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { catchUp.requireOrdinaryPrivateUse("supply-chain-tool-signer") }
        // every refusal above left no state behind: the intact chain still starts at sequence zero
        catchUp.acceptTimeChain(links)
        catchUp.requireOrdinaryPrivateUse("supply-chain-tool-signer")
        // the accepted head is durable: a restart must catch up from head+1, and a stale replay refuses
        val restarted = state("catchup", clock)
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { restarted.requireOrdinaryPrivateUse("supply-chain-tool-signer") }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { restarted.acceptTimeChain(links.takeLast(1)) }
        val more = chain(links.last(), 4L..4L)
        clock[0] = at(100).plusNanos(250_000_000)
        restarted.acceptTimeChain(more.drop(1))
        restarted.requireOrdinaryPrivateUse("supply-chain-tool-signer")
        println("NON_LIVE_CONTRACT_ONLY genesis one-use/binding and chain catch-up passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * B1: every chain object is valid EXACTLY 24 h after issued_at; only the single final head at the exact teardown
 * is valid 31 days. Short, long, off-by-one, expired, re-final and restart controls for the shared validity rule.
 */
internal fun temporalExactValidityTest() {
    val fixture = temporalFixture(java.time.Duration.ofDays(5))
    val h = fixture.binding.horizon
    val signer = timeSigner(fixture)
    val day = java.time.Duration.ofHours(24)
    val wrongLengths = listOf(java.time.Duration.ofSeconds(1800), java.time.Duration.ofHours(1), day.minusSeconds(1),
        day.plusSeconds(1), java.time.Duration.ofDays(31))
    // genesis: the exact value signs; every other validity, including the old horizon+31d bound, is refused
    for (artefact in GenesisJws.Artefact.entries) {
        GenesisJws.sign(artefact, "k", genesisPayload(fixture, artefact), h, signer)
        for (length in wrongLengths) refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            GenesisJws.sign(artefact, "k", genesisPayload(fixture, artefact) {
                it["expires_at"] = ts(h.runStart.plus(length).toString())
            }, h, signer)
        }
        refuse(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            GenesisJws.sign(artefact, "k", genesisPayload(fixture, artefact) {
                it["expires_at"] = ts(finalHeadExpiry(h.expiresAt).toString())
            }, h, signer)
        }
    }

    val root = Files.createTempDirectory("bgow-temporal-validity-")
    try {
        val clock = arrayOf(h.generatedAt)
        // A run is prepared, bound and verified no later than generated_at; the caller then moves the clock.
        fun make(name: String, jws: String, domain: String = name): TemporalRunState {
            clock[0] = h.generatedAt
            return TemporalRunState(root.resolve(name), h.runId, domain, { clock[0] },
                { ChronoUnit.NANOS.between(h.generatedAt, clock[0]) }).also {
                it.prepareProspective(h, fixture.binding.lockSha256); it.bindBootstrapInputs(fixture.binding)
                it.acceptSignedBootstrap(jws)
            }
        }
        val bootstrap = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
        }
        fun verified(name: String) = make(name, bootstrap)
        fun anchor(sequence: Long, issued: Instant, previous: String, expires: Instant = exactExpiry(issued)) =
            timeAnchor(fixture, sequence, issued, expires, previous)

        // exact successors accept; short, long and off-by-one successors refuse without touching state
        val v1 = verified("v1")
        clock[0] = h.runStart.plusNanos(250_000_000)
        v1.acceptTimeAnchor(fixture.anchor0)
        val t1 = h.runStart.plusSeconds(1)
        for (length in wrongLengths) refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            v1.acceptTimeAnchor(anchor(1, t1, fixture.anchor0, t1.plus(length)))
        }
        val l1 = anchor(1, t1, fixture.anchor0)
        v1.acceptTimeAnchor(l1)
        // issued_at only has to be >= the prior one: a same-second successor is legal, an earlier one is not
        val sameSecond = anchor(2, t1, l1)
        v1.acceptTimeAnchor(sameSecond)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            v1.acceptTimeAnchor(anchor(3, h.runStart, sameSecond))
        }

        // an expired head never seeds time, at any distance from the wall clock, and is told apart from a skewed one
        val v2 = verified("v2")
        clock[0] = h.runStart.plus(day).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { v2.acceptTimeAnchor(fixture.anchor0) }
        clock[0] = h.runStart.plus(day)
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { v2.acceptTimeAnchor(fixture.anchor0) }
        clock[0] = h.runStart.plusSeconds(600)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { v2.acceptTimeAnchor(fixture.anchor0) }
        // a final link dated beyond the five-minute skew AHEAD of the wall clock is refused as well
        clock[0] = h.runStart.plusNanos(250_000_000)
        v2.acceptTimeAnchor(fixture.anchor0)
        val future = anchor(1, h.runStart.plusSeconds(301), fixture.anchor0)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { v2.acceptTimeAnchor(future) }
        v2.acceptTimeAnchor(anchor(1, h.runStart.plusSeconds(300), fixture.anchor0))

        // the single final head: exactly teardown + 31 d; not +24 h, not another length, not after teardown
        val v3 = verified("v3")
        clock[0] = h.runStart.plusNanos(250_000_000)
        v3.acceptTimeAnchor(fixture.anchor0)
        clock[0] = h.expiresAt.plusNanos(250_000_000)
        for (expires in listOf(exactExpiry(h.expiresAt), h.expiresAt.plus(30, ChronoUnit.DAYS),
            finalHeadExpiry(h.expiresAt).plusSeconds(1), finalHeadExpiry(h.expiresAt).minusSeconds(1))) {
            refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
                v3.acceptTimeAnchor(anchor(1, h.expiresAt, fixture.anchor0, expires))
            }
        }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            v3.acceptTimeAnchor(anchor(1, h.expiresAt.plusSeconds(1), fixture.anchor0, exactExpiry(h.expiresAt.plusSeconds(1))))
        }
        val finalHead = anchor(1, h.expiresAt, fixture.anchor0, finalHeadExpiry(h.expiresAt))
        v3.acceptTimeAnchor(finalHead)
        // a seeded final head is no private-use authority at or after teardown
        refuse(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { v3.requireOrdinaryPrivateUse("supply-chain-tool-signer") }
        // re-final: nothing may follow it, not even a same-second, exactly valid, chain-valid successor
        for (issued in listOf(h.expiresAt, h.expiresAt.plusSeconds(1))) {
            refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
                v3.acceptTimeAnchor(anchor(2, issued, finalHead, if (issued == h.expiresAt) finalHeadExpiry(issued) else exactExpiry(issued)))
            }
        }
        // restart: the head is durable, the final head cannot be replayed to re-seed, nothing follows it
        val v3r = TemporalRunState(root.resolve("v3"), h.runId, "v3", { clock[0] },
            { ChronoUnit.NANOS.between(h.generatedAt, clock[0]) })
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { v3r.acceptTimeAnchor(finalHead) }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            v3r.acceptTimeAnchor(anchor(2, h.expiresAt, finalHead, finalHeadExpiry(h.expiresAt)))
        }

        // an expired final head (its own +31 d have passed) is refused as time authority, at and beyond the expiry
        val v4 = verified("v4")
        clock[0] = h.runStart.plusNanos(250_000_000)
        v4.acceptTimeAnchor(fixture.anchor0)
        for (delay in listOf(finalHeadExpiry(h.expiresAt).plusSeconds(1), finalHeadExpiry(h.expiresAt))) {
            clock[0] = delay
            refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { v4.acceptTimeAnchor(finalHead) }
        }

        // signing interval of the key row is a per-link predicate: an out-of-window link on ANY page refuses
        val window = withTimeSignerWindow(fixture, h.runStart.plusSeconds(3600), h.runStart.plus(30, ChronoUnit.DAYS))
        val v5 = make("v5", window.second)
        val chain = listOf(fixture.anchor0, anchor(1, h.runStart.plusSeconds(7200), fixture.anchor0))
        clock[0] = h.runStart.plusSeconds(7200).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { v5.acceptTimeChain(chain) }   // sequence zero is before the window
        val v6 = verified("v6")
        clock[0] = h.runStart.plusSeconds(7200).plusNanos(250_000_000)
        v6.acceptTimeChain(chain)                                                          // same chain, unrestricted key row
        val late = withTimeSignerWindow(fixture, h.runStart, h.runStart.plusSeconds(60))
        val v7 = make("v7", late.second)
        clock[0] = h.runStart.plusSeconds(7200).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { v7.acceptTimeChain(chain) } // the last link is after the window
        // signing_not_after is exclusive: a link issued exactly at it is refused, one second earlier is accepted
        val edge = withTimeSignerWindow(fixture, h.runStart, h.runStart.plusSeconds(7200))
        val v8 = make("v8", edge.second)
        clock[0] = h.runStart.plusSeconds(7200).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { v8.acceptTimeChain(chain) }
        val wide = withTimeSignerWindow(fixture, h.runStart, h.runStart.plusSeconds(7201))
        make("v9", wide.second).also { clock[0] = h.runStart.plusSeconds(7200).plusNanos(250_000_000) }.acceptTimeChain(chain)

        // The trusted-time key signs only the final anchor: the exact next link of the chain, issued at the
        // teardown, valid 31 days. Every deviation refuses before the one-shot operation could be spent.
        val v10 = make("v10", bootstrap, domain = "trusted-time")
        clock[0] = h.runStart.plusNanos(250_000_000)
        v10.acceptTimeAnchor(fixture.anchor0)
        val kid = "trusted-time-signer." + Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(fixture.timeKey.public.encoded))
        fun finalInput(sequence: Long = 1, issued: Instant = h.expiresAt, expires: Instant = finalHeadExpiry(h.expiresAt),
                       previous: String = fixture.anchor0, version: String = kid, extra: Boolean = false): ByteArray {
            val header = tj("alg" to ts("ES256"), "kid" to ts(version),
                "typ" to ts("application/vnd.bg-open-wallet.trusted-time-anchor.v1+jws"))
            val fields = linkedMapOf<String, JsonValue>("profile_id" to ts(h.profileId), "run_id" to ts(h.runId),
                "sequence" to JsonInteger(sequence), "issued_at" to ts(issued.toString()),
                "expires_at" to ts(expires.toString()), "previous_digest" to ts(sha(previous.toByteArray(Charsets.US_ASCII))))
            if (extra) fields["extra"] = ts("x")
            return (b64(CanonicalJson.bytes(header)) + "." + b64(CanonicalJson.bytes(JsonObject(fields)))).toByteArray(Charsets.US_ASCII)
        }
        for (bad in listOf(finalInput(expires = exactExpiry(h.expiresAt)), finalInput(issued = h.expiresAt.minusSeconds(1),
            expires = exactExpiry(h.expiresAt.minusSeconds(1))), finalInput(sequence = 2), finalInput(previous = "x"),
            finalInput(version = "trusted-time-signer.other"), finalInput(extra = true), "not.a.jws.input".toByteArray())) {
            refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { v10.validateAndReserveFinalOperation("trusted-time-signer", kid, "c".repeat(64), bad) }
        }
        val noHead = make("v11", bootstrap, domain = "trusted-time")
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) {
            noHead.validateAndReserveFinalOperation("trusted-time-signer", kid, "c".repeat(64), finalInput())
        }
        val preFinal = h.expiresAt.minusSeconds(1)
        val predecessor = anchor(1, preFinal, fixture.anchor0)
        clock[0] = preFinal
        v10.acceptTimeAnchor(predecessor)
        clock[0] = h.expiresAt
        v10.validateAndReserveFinalOperation("trusted-time-signer", kid, "c".repeat(64), finalInput(2, previous = predecessor))
        println("NON_LIVE_CONTRACT_ONLY exact 24h validity, expired/re-final/restart and signing-interval controls passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * N1: restart recovery is one COMPLETE chain from the durable head (baseline: all required pages, no partial
 * acceptance), so a broker whose head is far behind must recover. A 30-day run at the 15-minute heartbeat is the
 * longest legal chain; it is accepted whole, within the RPC time budget, with the final head and expired
 * intermediates, and every partial, gapped, stale or over-long variant refuses without changing state.
 */
internal fun temporalCompleteRecoveryTest() {
    val fixture = temporalFixture(java.time.Duration.ofDays(30))
    val h = fixture.binding.horizon
    val quarter = java.time.Duration.ofMinutes(15)
    // sequence 0..2 879 every 15 minutes, then the single final head at the teardown: 2 881 links (< 2 882).
    val links = ArrayList<String>(2_882)
    links += fixture.anchor0
    for (n in 1..2_879) {
        val issued = h.runStart.plus(quarter.multipliedBy(n.toLong()))
        links += timeAnchor(fixture, n.toLong(), issued, exactExpiry(issued), links.last())
    }
    links += timeAnchor(fixture, 2_880, h.expiresAt, finalHeadExpiry(h.expiresAt), links.last())
    check(links.size == 2_881 && links.sumOf { it.length } < 4 shl 20)

    val root = Files.createTempDirectory("bgow-temporal-complete-")
    try {
        val clock = arrayOf(h.generatedAt)
        val bootstrap = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
        }
        fun verified(name: String): TemporalRunState {
            clock[0] = h.generatedAt
            return TemporalRunState(root.resolve(name), h.runId, name, { clock[0] },
                { ChronoUnit.NANOS.between(h.generatedAt, clock[0]) }).also {
                it.prepareProspective(h, fixture.binding.lockSha256); it.bindBootstrapInputs(fixture.binding)
                it.acceptSignedBootstrap(bootstrap)
            }
        }
        fun state(name: String) = TemporalRunState(root.resolve(name), h.runId, name, { clock[0] },
            { ChronoUnit.NANOS.between(h.generatedAt, clock[0]) })
        fun at(link: Int): Instant = if (link == 2_880) h.expiresAt else h.runStart.plus(quarter.multipliedBy(link.toLong()))

        // 1. the longest legal chain, incl. its final head, in one recovery, from nothing, inside the RPC time budget
        val full = verified("full")
        clock[0] = h.expiresAt.plusNanos(250_000_000)
        val started = System.nanoTime()
        full.acceptTimeChain(links)
        val millis = (System.nanoTime() - started) / 1_000_000
        println("temporal-complete-recovery: ${links.size} links accepted in $millis ms")
        check(millis < 8_000) { "complete recovery of the longest legal chain took $millis ms (RPC client timeout is 10 s)" }
        // a seeded final head is no private-use authority at the teardown; nothing follows it; the head is durable
        refuse(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { full.requireOrdinaryPrivateUse("supply-chain-tool-signer") }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            state("full").acceptTimeChain(listOf(timeAnchor(fixture, 2_881, h.expiresAt, finalHeadExpiry(h.expiresAt), links.last())))
        }

        // 2. a durable head far behind: 10 links accepted, restart, then 1 990 more in one recovery (> 120 links)
        val behind = verified("behind")
        clock[0] = at(10).plusNanos(250_000_000)
        behind.acceptTimeChain(links.subList(0, 11))
        clock[0] = at(2_000).plusNanos(250_000_000)
        val restarted = state("behind")
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { restarted.requireOrdinaryPrivateUse("supply-chain-tool-signer") }
        restarted.acceptTimeChain(links.subList(11, 2_001))
        restarted.requireOrdinaryPrivateUse("supply-chain-tool-signer")

        // 3. causal refusals over the long chain, each without touching state (the whole chain still recovers after)
        val partial = verified("partial")
        clock[0] = at(2_000).plusNanos(250_000_000)
        // a prefix ends 1 000 links (250 h) ago: expired, so no time authority; complete-or-nothing
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { partial.acceptTimeChain(links.subList(0, 1_001)) }
        // a prefix that is unexpired but older than the skew is a missed exact time
        clock[0] = at(1_000).plusSeconds(600)
        refuse(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { partial.acceptTimeChain(links.subList(0, 1_001)) }
        clock[0] = at(2_000).plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {   // one missing link deep inside
            partial.acceptTimeChain(links.subList(0, 1_500) + links.subList(1_501, 2_001))
        }
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {   // a forged link deep inside (wrong signer)
            val forged = timeAnchor(fixture, 1_200, at(1_200), exactExpiry(at(1_200)), links[1_199], key = keypair())
            partial.acceptTimeChain(links.subList(0, 1_200) + forged + links.subList(1_201, 2_001))
        }
        refuse(KeyBrokerRefusalReason.WRONG_OPERATION) { partial.acceptTimeChain(links + listOf(links.last(), links.last())) }
        partial.acceptTimeChain(links.subList(0, 2_001))           // nothing above changed state: the chain still recovers
        // a successor after the final head inside one recovery refuses as a whole
        val late = verified("late")
        clock[0] = h.expiresAt.plusNanos(250_000_000)
        refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            late.acceptTimeChain(links + timeAnchor(fixture, 2_881, h.expiresAt, finalHeadExpiry(h.expiresAt), links.last()))
        }
        // an expired last link, even after a complete chain, is no time authority (final head included)
        val expired = verified("expired")
        clock[0] = h.expiresAt.plus(java.time.Duration.ofDays(31)).plusSeconds(1)
        refuse(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { expired.acceptTimeChain(links) }
        clock[0] = h.expiresAt.plusNanos(250_000_000)
        expired.acceptTimeChain(links)
        println("NON_LIVE_CONTRACT_ONLY complete multi-page restart recovery, bounds and refusals passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** Issued run certificates (DER, subject SPKI) as BGOW-001.86 carries them: key_history for all, trust_roots for roots. */
internal fun certificateBootstrap(fixture: TemporalFixture, issued: Map<String, Pair<ByteArray, ByteArray>>,
                                  edit: (MutableList<JsonObject>, MutableList<JsonObject>) -> Unit = { _, _ -> }):
    Pair<ByteArray, BootstrapBinding> {
    val horizon = fixture.binding.horizon
    val body = StrictJson.parse(fixture.payload).objectValue()
    val roots = body.members.getValue("trust_roots").arrayValue().values.map(JsonValue::objectValue).toMutableList()
    val history = body.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue).toMutableList()
    val window = { subject: String -> listOf(horizon.runStart, RunCertificatePlan.row(subject)!!.notAfter(horizon)).map { ts(it.toString()) } }
    issued.keys.filter { RunCertificatePlan.row(it)!!.root }.forEach { subject ->
        val (der, spki) = issued.getValue(subject)
        val rootRow = roots.single { it.members["root_logical_key_id"] == ts(subject) }
        rootRow.members.putAll(linkedMapOf("root_logical_key_id" to ts(subject),
            "root_key_version_id" to ts(RunCertificatePlan.keyVersionId(subject, spki)), "root_der_sha256" to ts(sha(der)),
            "root_spki_sha256" to ts(sha(spki)), "valid_from" to window(subject)[0], "valid_until" to window(subject)[1]))
    }
    for ((subject, value) in issued) {
        history.removeAll { it.members["logical_key_id"] == ts(subject) }
        val (der, spki) = value
        history += tj("logical_key_id" to ts(subject), "key_version_id" to ts(RunCertificatePlan.keyVersionId(subject, spki)),
            "artifact_ids" to JsonArray(mutableListOf(ts("CERTIFICATE_" + subject.uppercase()))),
            "purpose" to ts("TRUST_BOOTSTRAP"), "algorithm" to ts("ES256"),
            "public_jwk" to tj("kty" to ts("EC"), "crv" to ts("P-256"), "x" to ts(b64(spki.copyOfRange(27, 59))),
                "y" to ts(b64(spki.copyOfRange(59, 91)))),
            "spki_sha256" to ts(sha(spki)), "certificate_der_sha256" to ts(sha(der)),
            "valid_from" to window(subject)[0], "valid_until" to window(subject)[1],
            "signing_not_before" to window(subject)[0], "signing_not_after" to window(subject)[1],
            "state" to ts("CURRENT"), "activation_sequence" to JsonInteger(1))
    }
    edit(roots, history)
    body.members["trust_roots"] = JsonArray(roots.toMutableList<JsonValue>())
    body.members["key_history"] = JsonArray(history.sortedBy { it.members.getValue("logical_key_id").stringValue() }
        .toMutableList<JsonValue>())
    return CanonicalJson.bytes(body) to
        fixture.binding.copy(trustRootRowsSha256 = sha(CanonicalJson.bytes(JsonArray(roots.toMutableList<JsonValue>()))))
}

/** A bootstrap JWS signed by the fixture key without the producer-side payload check, so op 17 alone judges it. */
internal fun rawBootstrap(fixture: TemporalFixture, payload: ByteArray, binding: BootstrapBinding): String {
    val header = CanonicalJson.bytes(tj("alg" to ts("ES256"), "kid" to ts(binding.signerVersionId),
        "typ" to ts("application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws")))
    val input = b64(header) + "." + b64(payload)
    return input + "." + b64(RunBootstrapJws.derToJose(Signature.getInstance("SHA256withECDSA").run {
        initSign(fixture.key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
    }))
}

/**
 * AC 6/AC 8 op 17 negatives of an issuance: each changes exactly one property of one row (an isolated pair with the
 * unedited bootstrap, which the issuing broker accepts); the ones a row can only carry consistently keep the version id
 * consistent so that the bootstrap stays well formed and only the issuance comparison can refuse it.
 */
internal fun bootstrapRowNegatives(horizon: RunHorizon, subjects: Collection<String>):
    List<Pair<String, (MutableList<JsonObject>, MutableList<JsonObject>) -> Unit>> {
    val rows = subjects.map { RunCertificatePlan.row(it)!! }
    val root = rows.first { it.root }.subject
    val leaf = rows.first { !it.root }.subject
    val otherSpki = p256().public.encoded
    val other = sha(otherSpki)
    fun key(history: List<JsonObject>, id: String) = history.single { it.members["logical_key_id"] == ts(id) }.members
    fun trust(roots: List<JsonObject>) = roots.single { it.members["root_logical_key_id"] == ts(root) }.members
    fun window(history: List<JsonObject>, id: String, from: Instant?, until: Instant?) {
        from?.let { key(history, id)["valid_from"] = ts(it.toString()); key(history, id)["signing_not_before"] = ts(it.toString()) }
        until?.let { key(history, id)["valid_until"] = ts(it.toString()); key(history, id)["signing_not_after"] = ts(it.toString()) }
    }
    val out = mutableListOf<Pair<String, (MutableList<JsonObject>, MutableList<JsonObject>) -> Unit>>(
        "leaf DER digest" to { _, history -> key(history, leaf)["certificate_der_sha256"] = ts("1".repeat(64)) },
        "root DER digest in key_history" to { _, history -> key(history, root)["certificate_der_sha256"] = ts("1".repeat(64)) },
        "root DER digest in trust_roots" to { roots, _ -> trust(roots)["root_der_sha256"] = ts("1".repeat(64)) },
        "leaf SPKI digest" to { _, history ->
            key(history, leaf)["spki_sha256"] = ts(other)
            key(history, leaf)["key_version_id"] = ts("$leaf." + b64(java.util.HexFormat.of().parseHex(other)))
            key(history, leaf)["public_jwk"] = tj("kty" to ts("EC"), "crv" to ts("P-256"),
                "x" to ts(b64(otherSpki.copyOfRange(27, 59))), "y" to ts(b64(otherSpki.copyOfRange(59, 91))))
        },
        "root SPKI digest in trust_roots" to { roots, _ ->
            trust(roots)["root_spki_sha256"] = ts(other)
            trust(roots)["root_key_version_id"] = ts("$root." + b64(java.util.HexFormat.of().parseHex(other)))
        },
        "missing key_history row" to { _, history -> history.remove(history.single { it.members["logical_key_id"] == ts(leaf) }) },
        "missing trust_roots row" to { roots, _ ->
            val spki = trust(roots).getValue("root_spki_sha256").stringValue()
            trust(roots)["root_key_version_id"] = ts("unplanned-root." + b64(java.util.HexFormat.of().parseHex(spki)))
            trust(roots)["root_logical_key_id"] = ts("unplanned-root")
        },
        "leaf valid_from run_start + 1 s" to { _, history -> window(history, leaf, horizon.runStart.plusSeconds(1), null) },
        "root key_history window" to { _, history -> window(history, root, null, horizon.expiresAt) },
        "trust_roots row window" to { roots, _ ->
            trust(roots)["valid_until"] = ts(RunCertificatePlan.row(root)!!.notAfter(horizon).minusSeconds(1).toString())
        },
        "signing_not_before differs from valid_from" to { _, history ->
            key(history, leaf)["signing_not_before"] = ts(horizon.runStart.plusSeconds(1).toString())
        },
        "signing_not_after differs from valid_until" to { _, history ->
            key(history, leaf)["signing_not_after"] = ts(horizon.expiresAt.minusSeconds(1).toString())
        },
    )
    rows.firstOrNull { !it.root && it.validity == RunCertificateValidity.TEARDOWN }?.let { capped ->
        out += "valid_until T + 31 d for a teardown-capped leaf" to { _, history ->
            window(history, capped.subject, null, horizon.expiresAt.plus(java.time.Duration.ofDays(31)))
        }
    }
    rows.firstOrNull { !it.root && it.validity == RunCertificateValidity.TEARDOWN_PLUS_31_DAYS }?.let { status ->
        out += "valid_until T for a status leaf" to { _, history -> window(history, status.subject, null, horizon.expiresAt) }
    }
    return out
}

/**
 * AC 5/AC 6 (NON_LIVE_CONTRACT_ONLY): burn-before-sign in schema BGOW-TEMPORAL-5, accepted issuances across restart,
 * replay, crash-interrupted burn, uniqueness, clock and phase, the old-schema refusal and the op 17 isolated pairs.
 */
internal fun temporalRunCertificateStateTest() {
    val fixture = temporalFixture()
    val h = fixture.binding.horizon
    val chain = controlledChain(h)
    val subjects = RunCertificatePlan.rows.map { it.subject }
    val issued = subjects.associateWith { chain.certificates.getValue(it) to chain.spki(it) }
    val serial = { subject: String ->
        (java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(issued.getValue(subject).first
            .inputStream()) as java.security.cert.X509Certificate).serialNumber.toString(16)
    }
    val root = Files.createTempDirectory("bgow-temporal-certificates-")
    try {
        val now = arrayOf(h.generatedAt.minusSeconds(5))
        fun state(name: String) = TemporalRunState(root.resolve(name), h.runId, "status-trust",
            { now[0] }, { ChronoUnit.NANOS.between(h.generatedAt, now[0]) })
        fun file(name: String) = root.resolve(name).resolve("run-state.json")
        fun issue(target: TemporalRunState, ids: Collection<String> = subjects) = ids.forEach {
            target.beginCertificate(it, sha(issued.getValue(it).second), serial(it))
            target.commitCertificate(it, sha(issued.getValue(it).first))
        }
        fun bootstrap(edit: (MutableList<JsonObject>, MutableList<JsonObject>) -> Unit = { _, _ -> }): Pair<String, BootstrapBinding> {
            val (payload, binding) = certificateBootstrap(fixture, issued, edit)
            return rawBootstrap(fixture, payload, binding) to binding
        }
        fun unchanged(name: String, call: () -> Unit, reason: KeyBrokerRefusalReason) {
            val before = Files.readAllBytes(file(name))
            refuse(reason, call)
            check(Files.readAllBytes(file(name)).contentEquals(before)) { "a refused $reason changed the state" }
        }
        // Accepted issuances are durable: a restart keeps every burn and digest, so op 17 compares the reloaded issuance.
        val accepted = state("accepted")
        refuse(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { accepted.beginCertificate(subjects[0], "a".repeat(64), "f".repeat(32)) }
        accepted.prepareProspective(h, fixture.binding.lockSha256)
        now[0] = h.generatedAt
        issue(accepted)
        val persisted = StrictJson.parse(Files.readAllBytes(file("accepted"))).objectValue()
        check(persisted.members["schema"] == ts("BGOW-TEMPORAL-5") &&
            persisted.members.getValue("certificates").objectValue().members.size == 17)
        val restarted = state("accepted")
        for (subject in subjects) {
            unchanged("accepted", { restarted.beginCertificate(subject, "a".repeat(64), "f".repeat(32)) },
                KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        unchanged("accepted", { accepted.commitCertificate(subjects[0], "b".repeat(64)) }, KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        val (compact, binding) = bootstrap()
        restarted.bindBootstrapInputs(binding)
        unchanged("accepted", { restarted.beginCertificate("unplanned", "c".repeat(64), "e".repeat(32)) },
            KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        restarted.acceptSignedBootstrap(compact)
        check(state("accepted").phase() == TemporalPhase.VERIFIED)
        unchanged("accepted", { restarted.beginCertificate("unplanned", "c".repeat(64), "e".repeat(32)) },
            KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        // One certificate per SPKI and serial; refusals change nothing.
        val unique = state("unique")
        now[0] = h.generatedAt.minusSeconds(5)
        unique.prepareProspective(h, fixture.binding.lockSha256)
        issue(unique, listOf("ka-status-signer"))
        unchanged("unique", { unique.beginCertificate("pid-status-signer", sha(chain.spki("ka-status-signer")),
            serial("pid-status-signer")) }, KeyBrokerRefusalReason.WRONG_OPERATION)
        unchanged("unique", { unique.beginCertificate("pid-status-signer", sha(chain.spki("pid-status-signer")),
            serial("ka-status-signer")) }, KeyBrokerRefusalReason.WRONG_OPERATION)
        issue(unique, listOf("pid-status-signer"))
        // generated_at is the last second: one second later nothing is burned; after op 14 nothing either.
        now[0] = h.generatedAt.plusSeconds(1)
        unchanged("unique", { unique.beginCertificate("poa-status-signer", sha(chain.spki("poa-status-signer")),
            serial("poa-status-signer")) }, KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        val bound = state("bound")
        now[0] = h.generatedAt.minusSeconds(5)
        bound.prepareProspective(h, fixture.binding.lockSha256)
        bound.bindBootstrapInputs(binding)
        unchanged("bound", { bound.beginCertificate("ka-status-signer", sha(chain.spki("ka-status-signer")),
            serial("ka-status-signer")) }, KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        // A crash after the durable burn: the subject is never signed again, and op 17 fails the run closed.
        val crashed = state("crashed")
        crashed.prepareProspective(h, fixture.binding.lockSha256)
        crashed.beginCertificate("wp-ka-signer", sha(chain.spki("wp-ka-signer")), serial("wp-ka-signer"))
        val recovered = state("crashed")
        unchanged("crashed", { recovered.beginCertificate("wp-ka-signer", sha(chain.spki("wp-ka-signer")),
            serial("wp-ka-signer")) }, KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        issue(recovered, subjects - "wp-ka-signer")
        recovered.bindBootstrapInputs(binding)
        unchanged("crashed", { recovered.acceptSignedBootstrap(compact) }, KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        // The old schema fails closed: no read, migration, rewrite, deletion or cleanup.
        val old = root.resolve("old")
        Files.createDirectory(old)
        val legacy = StrictJson.parse(Files.readAllBytes(file("unique"))).objectValue().also {
            it.members.remove("certificates")
            it.members["schema"] = ts("BGOW-TEMPORAL-4")
        }
        Files.write(old.resolve("run-state.json"), CanonicalJson.bytes(legacy))
        Files.setPosixFilePermissions(old.resolve("run-state.json"), java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
        val legacyBytes = Files.readAllBytes(old.resolve("run-state.json"))
        refuse(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { state("old") }
        check(Files.readAllBytes(old.resolve("run-state.json")).contentEquals(legacyBytes) &&
            Files.list(old).use { it.count() } == 1L) { "the old-schema file was touched" }
        // Op 17 isolated pairs: the unedited bootstrap is accepted; each one-property edit is refused without change.
        for ((index, negative) in bootstrapRowNegatives(h, subjects).withIndex()) {
            val name = "pair-$index"
            val target = state(name)
            target.prepareProspective(h, fixture.binding.lockSha256)
            issue(target)
            val (edited, editedBinding) = bootstrap(negative.second)
            target.bindBootstrapInputs(editedBinding)
            unchanged(name, { target.acceptSignedBootstrap(edited) }, KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
            // The broker of a cross-domain leaf issued nothing: it refuses globally malformed bootstraps
            // (root/key_history mismatch, missing canonical key/root, signing-window mismatch) and only accepts
            // leaf-specific issuance mismatches that belong to another issuing domain.
            val bystander = state("bystander-$index")
            bystander.prepareProspective(h, fixture.binding.lockSha256)
            bystander.bindBootstrapInputs(editedBinding)
            val globallyMalformed = negative.first.startsWith("signing_not") ||
                negative.first.startsWith("root ") ||
                negative.first.startsWith("trust_roots ") ||
                negative.first.startsWith("missing ")
            if (globallyMalformed) {
                refuse(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { bystander.acceptSignedBootstrap(edited) }
            } else bystander.acceptSignedBootstrap(edited)
        }
        val pair = state("pair-accepted")
        pair.prepareProspective(h, fixture.binding.lockSha256)
        issue(pair)
        pair.bindBootstrapInputs(binding)
        pair.acceptSignedBootstrap(compact)
        println("NON_LIVE_CONTRACT_ONLY run certificate state: schema 5 burn/commit, restart, replay, crash, uniqueness, " +
            "clock, phase, old schema and ${bootstrapRowNegatives(h, subjects).size} op 17 pairs passed")
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}
