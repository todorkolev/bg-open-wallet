package bg.openwallet.services.pidprovider.abca

import org.keycloak.authentication.ClientAuthenticatorFactory
import org.keycloak.protocol.ProtocolMapper
import org.keycloak.provider.Spi
import org.postgresql.ds.PGSimpleDataSource
import java.time.Instant
import java.util.ServiceLoader
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

private val NOW = Instant.parse("2026-11-27T04:00:00Z")
private val BINDING = AbcaBinding("onboarding-synthetic-v1", "issuer-realm", "wallet-client")
private val STATUS = AbcaStatus("https://status.bg-open-wallet.test/wia/v1/run/list-1", 3, NOW.plusSeconds(3_000_000))

fun main() {
    val tests = linkedMapOf<String, () -> Unit>(
        "keycloak-spi-discovery" to ::spiDiscovery,
        "broker-mac-input-and-versions" to ::brokerMacReferences,
        "attestation-and-challenge-proof" to ::proofs,
        "association-shortest-lifetime" to ::expiry,
        "ambiguous-or-malformed-broker-mac-refused" to ::badBrokerResponses,
    )
    System.getProperty("bgow.abca.test.jdbc")?.let { jdbc ->
        tests["postgres-atomic-challenge-and-status-association"] = { postgres(jdbc) }
    }
    tests.forEach { (name, test) ->
        test()
        println("PASS $name")
    }
    println("PROOF abca tests=${tests.size} jdk=${System.getProperty("java.specification.version")}")
}

private fun spiDiscovery() {
    check(System.getProperty("java.specification.version") == "21")
    fun <T> registered(service: Class<T>, impl: Class<out T>): Boolean =
        ServiceLoader.load(service).stream().anyMatch { it.type() == impl }

    check(registered(ClientAuthenticatorFactory::class.java, AbcaAuthenticatorFactory::class.java))
    check(registered(ProtocolMapper::class.java, AbcaStatusMapper::class.java))
    check(registered(Spi::class.java, AbcaRuntimeSpi::class.java))
    check(AbcaRuntimeSpi().providerClass == AbcaRuntime::class.java)
}

private fun brokerMacReferences() {
    val token = "exact.access.token"
    val expected = """{"access_token_sha256":"${java.util.HexFormat.of().formatHex(
        java.security.MessageDigest.getInstance("SHA-256").digest(token.toByteArray(Charsets.US_ASCII))
    )}","client_id":"wallet-client","domain":"BGOW_ABCA_CLIENT_STATUS_ASSOCIATION_REFERENCE_V1","profile_id":"onboarding-synthetic-v1","realm_id":"issuer-realm"}"""
    val mac = AbcaMac { artifact, key, purpose, domain, input, lookup ->
        check(artifact == "CONTROL_PID_PROVIDER_ABCA_ASSOCIATION_REFERENCE" && key == "pid-provider-abca-mac")
        check(purpose == "ABCA_CLIENT_STATUS_ASSOCIATION_REFERENCE" && domain == "pid-provider-abca")
        check(input.toString(Charsets.US_ASCII) == expected && token !in input.toString(Charsets.US_ASCII))
        if (lookup) listOf(ByteArray(32) { 1 }, ByteArray(32) { 2 }) else listOf(ByteArray(32) { 1 })
    }
    val active = associationReferences(mac, BINDING, token, false).single()
    val versions = associationReferences(mac, BINDING, token, true)
    check(versions.first() == active && versions.size == 2 && versions.all { decode(it).size == 32 })
}

private fun expiry() {
    check(associationExpiry(NOW.plusSeconds(3000), STATUS, NOW) == NOW.plusSeconds(900))
    check(associationExpiry(NOW.plusSeconds(120), STATUS, NOW) == NOW.plusSeconds(120))
    check(associationExpiry(NOW.plusSeconds(3000), STATUS.copy(expiresAt = NOW.plusSeconds(10)), NOW) == NOW.plusSeconds(10))
    check(runCatching { associationExpiry(NOW, STATUS, NOW) }.isFailure)
}

private fun badBrokerResponses() {
    listOf(emptyList(), listOf(ByteArray(31)), listOf(ByteArray(32), ByteArray(32)), List(3) { ByteArray(32) }).forEach { tags ->
        val broker = AbcaMac { _, _, _, _, _, _ -> tags }
        check(runCatching { associationReferences(broker, BINDING, "x.y.z", true) }.isFailure)
    }
    val unavailable = AbcaMac { _, _, _, _, _, _ -> error("broker unavailable") }
    check(runCatching { associationReferences(unavailable, BINDING, "x.y.z", true) }.isFailure)
}

private fun postgres(jdbc: String) {
    val schemaName = "abca_" + java.util.UUID.randomUUID().toString().replace("-", "")
    val source = PGSimpleDataSource().apply {
        setURL(jdbc)
        user = "abca_test"
    }
    source.connection.use { connection ->
        connection.createStatement().use { it.execute("CREATE SCHEMA $schemaName") }
    }
    source.currentSchema = schemaName
    try {
        comparePostgresOutcomes(source)
    } finally {
        source.connection.use { connection ->
            connection.createStatement().use { it.execute("DROP SCHEMA $schemaName CASCADE") }
        }
    }
}

private fun comparePostgresOutcomes(source: PGSimpleDataSource) {
    source.connection.use { connection ->
        connection.createStatement().use { statement ->
            val schema = requireNotNull(AbcaRuntime::class.java.getResourceAsStream("/db/abca/V1__abca.sql"))
                .bufferedReader().use { it.readText() }
            statement.execute(schema)
        }
    }
    val state = PostgresAbcaState(source)
    val holder = "a".repeat(64)
    val nonce = state.challenge(BINDING, holder, NOW)
    check(decode(nonce).size == 32)
    check(!state.consume(BINDING.copy(clientId = "another-client"), nonce, holder, NOW))
    check(!state.consume(BINDING, nonce, "b".repeat(64), NOW))
    val latch = CountDownLatch(1)
    Executors.newFixedThreadPool(2).use { executor ->
        val attempts = List(2) { executor.submit<Boolean> { latch.await(); state.consume(BINDING, nonce, holder, NOW) } }
        latch.countDown()
        check(attempts.count { it.get() } == 1)
    }
    check(!state.consume(BINDING, nonce, holder, NOW))
    val expired = state.challenge(BINDING, holder, NOW)
    check(!state.consume(BINDING, expired, holder, NOW.plusSeconds(300)))

    val active = encode(ByteArray(32) { 1 })
    val previous = encode(ByteArray(32) { 2 })
    state.associate(BINDING, previous, STATUS, NOW.plusSeconds(900))
    check(state.lookup(BINDING, listOf(active, previous), NOW) == STATUS)
    check(state.lookup(BINDING.copy(realmId = "foreign"), listOf(previous), NOW) == null)
    check(state.lookup(BINDING, listOf(previous), NOW.plusSeconds(900)) == null)
    state.associate(BINDING, active, STATUS, NOW.plusSeconds(900))
    check(runCatching { state.lookup(BINDING, listOf(active, previous), NOW) }.isFailure)

    fun count(table: String): Int = source.connection.use { connection ->
        connection.createStatement().use { statement ->
            statement.executeQuery("SELECT count(*) FROM $table").use { rows -> check(rows.next()); rows.getInt(1) }
        }
    }
    val challengeTable = "bgow_abca_challenge"
    val statusTable = "bgow_abca_client_status"
    val now = maxOf(Instant.now(), NOW.plusSeconds(3600))
    val foreign = BINDING.copy(clientId = "foreign-wallet")
    state.challenge(foreign, holder, NOW)
    val live = state.challenge(BINDING, holder, now)
    // Inline pruning on BINDING removed its expired row, while foreign's expired row remains until foreign inserts or pruneExpired runs.
    check(count(challengeTable) == 2)
    val foreignNonce = state.challenge(foreign, holder, now)
    check(count(challengeTable) == 2)
    state.associate(BINDING, "live", STATUS, now.plusSeconds(900))
    state.associate(foreign, "foreign", STATUS, now.plusSeconds(900))
    check(state.pruneExpired(now, limit = 1) == 1)
    check(count(challengeTable) == 2 && count(statusTable) == 3)
    state.maintain(BINDING, now, now.plusSeconds(60))
    check(count(challengeTable) == 2 && count(statusTable) == 2)
    state.maintain(BINDING, now, now)
    check(count(challengeTable) == 1 && count(statusTable) == 1)
    check(!state.consume(BINDING, live, holder, now))
    check(state.consume(foreign, foreignNonce, holder, now))
    check(state.lookup(BINDING, listOf("live"), now) == null)
    check(state.lookup(foreign, listOf("foreign"), now) == STATUS)
    val bounded = PostgresAbcaState(source, maxActiveChallenges = 2)
    val capBinding = BINDING.copy(clientId = "capped-wallet")
    bounded.challenge(capBinding, holder, now)
    bounded.challenge(capBinding, holder, now)
    check(runCatching { bounded.challenge(capBinding, holder, now) }.exceptionOrNull()?.message == "ABCA_CHALLENGE_CAPACITY_EXCEEDED")
    bounded.challenge(capBinding, holder, now.plusSeconds(300))
    val closed = Instant.now().minusSeconds(1)
    check(runCatching { state.challenge(BINDING, holder, now, closed) }.isFailure)
    check(runCatching { state.associate(BINDING, "late", STATUS, now.plusSeconds(60), closed) }.isFailure)
    println("PASS postgres-abca-bounded-expiry-and-teardown")

}

private fun proofs() {
    val path = java.nio.file.Files.createTempDirectory("bgow-abca-keytool-")
    val storeFile = path.resolve("test-only.p12")
    try {
        val keytool = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "keytool")
        val process = ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", "issuer", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=ABCA synthetic fixture", "-ext", "KU=digitalSignature", "-validity", "1", "-storetype", "PKCS12",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only").redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        check(process.waitFor() == 0) { output }
        val store = java.security.KeyStore.getInstance("PKCS12")
        java.nio.file.Files.newInputStream(storeFile).use { store.load(it, "fixture-only".toCharArray()) }
        val certificate = store.getCertificate("issuer") as java.security.cert.X509Certificate
        val issuerKey = store.getKey("issuer", "fixture-only".toCharArray()) as java.security.PrivateKey
        val holder = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val holderKey = holder.public as java.security.interfaces.ECPublicKey
        fun coordinate(value: java.math.BigInteger): String {
            val bytes = value.toByteArray()
            val canonical = ByteArray(32)
            val length = minOf(bytes.size, 32)
            bytes.copyInto(canonical, 32 - length, bytes.size - length)
            return encode(canonical)
        }
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val validStatus = STATUS.copy(expiresAt = now.plusSeconds(3_000_000))
        val mapper = com.fasterxml.jackson.databind.ObjectMapper()
        fun jwt(header: Map<String, Any>, claims: Map<String, Any>, key: java.security.PrivateKey): String {
            val input = "${encode(mapper.writeValueAsBytes(header))}.${encode(mapper.writeValueAsBytes(claims))}"
            val signature = java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(key)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            }
            return "$input.${encode(signature)}"
        }
        val wiaHeader = mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt",
            "x5c" to listOf(java.util.Base64.getEncoder().encodeToString(certificate.encoded)))
        val wiaPayload = mapOf("sub" to BINDING.clientId, "exp" to now.epochSecond + 900, "client_status" to validStatus.claim(),
            "cnf" to mapOf("jwk" to mapOf("kty" to "EC", "crv" to "P-256",
                "x" to coordinate(holderKey.w.affineX), "y" to coordinate(holderKey.w.affineY))))
        val audience = "https://pid.bg-open-wallet.test"
        val nonce = encode(ByteArray(32) { 9 })
        val popHeader = mapOf("alg" to "ES256", "typ" to "oauth-client-attestation-pop+jwt")
        val popPayload = mapOf("iss" to BINDING.clientId, "aud" to audience, "iat" to now.epochSecond,
            "jti" to encode(ByteArray(16) { 11 }), "challenge" to nonce)
        val wia = jwt(wiaHeader, wiaPayload, issuerKey)
        val pop = jwt(popHeader, popPayload, holder.private)
        fun verify(attestation: String = wia, proof: String = pop, admit: Boolean = true) =
            verifyAbcaProof(attestation, proof, BINDING, audience, now,
                { chain, _ -> chain.single().encoded.contentEquals(certificate.encoded) }, { status, _ -> status == validStatus && admit })
        val verified = verify()
        val spkiSha256 = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(holderKey.encoded))
        check(verified == VerifiedAbcaProof(validStatus, nonce, spkiSha256))
        check(verify(proof = jwt(popHeader, popPayload - "challenge", holder.private)).challenge == null)
        check(runCatching { verify(proof = jwt(popHeader, popPayload, issuerKey)) }.isFailure)
        check(runCatching { verify(proof = jwt(popHeader, popPayload + ("aud" to "https://foreign.test"), holder.private)) }.isFailure)
        check(runCatching { verify(attestation = jwt(wiaHeader, wiaPayload + ("exp" to now.epochSecond), issuerKey)) }.isFailure)
        check(runCatching { verify(admit = false) }.isFailure)
    } finally {
        java.nio.file.Files.deleteIfExists(storeFile)
        java.nio.file.Files.delete(path)
    }
}
