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
        "kot10-abca-critical-ext-cache-control-and-rollback-hygiene" to ::kot10AbcaHygiene,
        "svc02-intermediate-ca-unsupported-critical-extension" to ::svc02IntermediateCaCriticalExtension,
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

private fun kot10AbcaHygiene() {
    // 1. Leaf certificate with unsupported critical extension is rejected by verifyAbcaProof
    val path = java.nio.file.Files.createTempDirectory("bgow-abca-crit-")
    val storeFile = path.resolve("crit.p12")
    try {
        val keytool = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "keytool")
        val process = ProcessBuilder(
            keytool.toString(), "-genkeypair", "-alias", "crit", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=ABCA critical ext fixture",
            "-ext", "KU=digitalSignature",
            "-ext", "1.3.6.1.4.1.55555.99.3:critical=04:01:01",
            "-validity", "1", "-storetype", "PKCS12",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only",
        ).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        check(process.waitFor() == 0) { output }
        val store = java.security.KeyStore.getInstance("PKCS12")
        java.nio.file.Files.newInputStream(storeFile).use { store.load(it, "fixture-only".toCharArray()) }
        val critCert = store.getCertificate("crit") as java.security.cert.X509Certificate
        check(critCert.hasUnsupportedCriticalExtension()) { "expected unsupported critical extension on test cert" }
        val issuerKey = store.getKey("crit", "fixture-only".toCharArray()) as java.security.PrivateKey
        val holder = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val holderKey = holder.public as java.security.interfaces.ECPublicKey
        fun coord(value: java.math.BigInteger): String {
            val bytes = value.toByteArray()
            val canonical = ByteArray(32)
            val len = minOf(bytes.size, 32)
            bytes.copyInto(canonical, 32 - len, bytes.size - len)
            return encode(canonical)
        }
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val validStatus = STATUS.copy(expiresAt = now.plusSeconds(3_000_000))
        val mapper = com.fasterxml.jackson.databind.ObjectMapper()
        fun jwt(header: Map<String, Any>, claims: Map<String, Any>, key: java.security.PrivateKey): String {
            val input = "${encode(mapper.writeValueAsBytes(header))}.${encode(mapper.writeValueAsBytes(claims))}"
            val sig = java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(key); update(input.toByteArray(Charsets.US_ASCII)); sign()
            }
            return "$input.${encode(sig)}"
        }
        val wia = jwt(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt",
                "x5c" to listOf(java.util.Base64.getEncoder().encodeToString(critCert.encoded))),
            mapOf("sub" to BINDING.clientId, "exp" to now.epochSecond + 900, "client_status" to validStatus.claim(),
                "cnf" to mapOf("jwk" to mapOf("kty" to "EC", "crv" to "P-256", "x" to coord(holderKey.w.affineX), "y" to coord(holderKey.w.affineY)))),
            issuerKey,
        )
        val pop = jwt(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation-pop+jwt"),
            mapOf("iss" to BINDING.clientId, "aud" to "https://pid.bg-open-wallet.test", "iat" to now.epochSecond,
                "jti" to encode(ByteArray(16) { 5 })),
            holder.private,
        )
        check(runCatching {
            verifyAbcaProof(wia, pop, BINDING, "https://pid.bg-open-wallet.test", now, { _, _ -> true }, { _, _ -> true })
        }.isFailure) { "leaf cert with unsupported critical extension must be rejected" }
    } finally {
        java.nio.file.Files.deleteIfExists(storeFile)
        java.nio.file.Files.delete(path)
    }

    // 2. KeycloakAbca invalid_client_attestation failure response includes Cache-Control: no-store
    var capturedResponse: jakarta.ws.rs.core.Response? = null
    val sessionProxy = java.lang.reflect.Proxy.newProxyInstance(
        org.keycloak.models.KeycloakSession::class.java.classLoader,
        arrayOf(org.keycloak.models.KeycloakSession::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "removeAttribute" -> null
            else -> throw UnsupportedOperationException(method.name)
        }
    } as org.keycloak.models.KeycloakSession
    val contextProxy = java.lang.reflect.Proxy.newProxyInstance(
        org.keycloak.authentication.ClientAuthenticationFlowContext::class.java.classLoader,
        arrayOf(org.keycloak.authentication.ClientAuthenticationFlowContext::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getSession" -> sessionProxy
            "getHttpRequest" -> throw IllegalStateException("trigger invalid_client_attestation")
            "failure" -> {
                capturedResponse = args[1] as jakarta.ws.rs.core.Response
                null
            }
            else -> throw UnsupportedOperationException(method.name)
        }
    } as org.keycloak.authentication.ClientAuthenticationFlowContext
    jakarta.ws.rs.ext.RuntimeDelegate.setInstance(MinimalJaxRsDelegate())
    try {
        AbcaAuthenticator.authenticateClient(contextProxy)
    } finally {
        jakarta.ws.rs.ext.RuntimeDelegate.setInstance(null)
    }
    val resp = checkNotNull(capturedResponse) { "expected failure response" }
    check(resp.status == 400 && resp.getHeaderString("Cache-Control") == "no-store") {
        "expected 400 with Cache-Control: no-store, got status=${resp.status} cc=${resp.getHeaderString("Cache-Control")}"
    }

    // 3. PostgresAbcaState.locked suppresses rollback failure and restores autoCommit=true in finally
    var autoCommitState = true
    var closed = false
    val originalError = java.sql.SQLException("primary failure")
    val rollbackError = java.sql.SQLException("rollback failure")
    val connProxy = java.lang.reflect.Proxy.newProxyInstance(
        java.sql.Connection::class.java.classLoader,
        arrayOf(java.sql.Connection::class.java),
    ) { _, method, args ->
        when (method.name) {
            "setAutoCommit" -> { autoCommitState = args[0] as Boolean; null }
            "getAutoCommit" -> autoCommitState
            "prepareStatement" -> throw originalError
            "rollback" -> throw rollbackError
            "close" -> { closed = true; null }
            else -> throw UnsupportedOperationException(method.name)
        }
    } as java.sql.Connection
    val dsProxy = java.lang.reflect.Proxy.newProxyInstance(
        javax.sql.DataSource::class.java.classLoader,
        arrayOf(javax.sql.DataSource::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "getConnection" -> connProxy
            else -> throw UnsupportedOperationException(method.name)
        }
    } as javax.sql.DataSource
    val state = PostgresAbcaState(dsProxy)
    val thrown = runCatching { state.maintain(BINDING, NOW, NOW) }.exceptionOrNull()
    check(thrown === originalError) { "original exception must be preserved, got $thrown" }
    check(thrown.suppressed.contains(rollbackError)) { "rollback exception must be attached as suppressed" }
    check(autoCommitState && closed) { "autoCommit must be restored to true ($autoCommitState) and connection closed ($closed)" }
}

private fun svc02IntermediateCaCriticalExtension() {
    val path = java.nio.file.Files.createTempDirectory("bgow-abca-inter-crit-")
    val storeFile = path.resolve("chain.p12")
    val csrFile = path.resolve("leaf.csr")
    val leafCerFile = path.resolve("leaf.cer")
    try {
        val keytool = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
        fun runKeytool(vararg args: String) {
            val process = ProcessBuilder(keytool, *args).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            check(process.waitFor() == 0) { output }
        }
        runKeytool(
            "-genkeypair", "-alias", "inter", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=ABCA intermediate CA critical ext",
            "-ext", "BC:critical=ca:true",
            "-ext", "KU=keyCertSign",
            "-ext", "1.3.6.1.4.1.55555.99.3:critical=04:01:01",
            "-validity", "1", "-storetype", "PKCS12",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only",
        )
        runKeytool(
            "-genkeypair", "-alias", "leaf", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=ABCA clean leaf",
            "-ext", "KU=digitalSignature",
            "-validity", "1", "-storetype", "PKCS12",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only",
        )
        runKeytool(
            "-certreq", "-alias", "leaf",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only",
            "-file", csrFile.toString(),
        )
        runKeytool(
            "-gencert", "-alias", "inter",
            "-infile", csrFile.toString(), "-outfile", leafCerFile.toString(),
            "-ext", "KU=digitalSignature",
            "-validity", "1",
            "-keystore", storeFile.toString(), "-storepass", "fixture-only",
        )
        val store = java.security.KeyStore.getInstance("PKCS12")
        java.nio.file.Files.newInputStream(storeFile).use { store.load(it, "fixture-only".toCharArray()) }
        val interCert = store.getCertificate("inter") as java.security.cert.X509Certificate
        val leafCert = java.nio.file.Files.newInputStream(leafCerFile).use {
            java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(it) as java.security.cert.X509Certificate
        }
        check(!leafCert.hasUnsupportedCriticalExtension()) { "leaf cert must not carry unsupported critical extension" }
        check(interCert.hasUnsupportedCriticalExtension()) { "intermediate CA cert must carry unsupported critical extension" }
        val leafKey = store.getKey("leaf", "fixture-only".toCharArray()) as java.security.PrivateKey
        val holder = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val holderKey = holder.public as java.security.interfaces.ECPublicKey
        fun coord(value: java.math.BigInteger): String {
            val bytes = value.toByteArray()
            val canonical = ByteArray(32)
            val len = minOf(bytes.size, 32)
            bytes.copyInto(canonical, 32 - len, bytes.size - len)
            return encode(canonical)
        }
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val validStatus = STATUS.copy(expiresAt = now.plusSeconds(3_000_000))
        val mapper = com.fasterxml.jackson.databind.ObjectMapper()
        fun jwt(header: Map<String, Any>, claims: Map<String, Any>, key: java.security.PrivateKey): String {
            val input = "${encode(mapper.writeValueAsBytes(header))}.${encode(mapper.writeValueAsBytes(claims))}"
            val sig = java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(key); update(input.toByteArray(Charsets.US_ASCII)); sign()
            }
            return "$input.${encode(sig)}"
        }
        val wiaClaims = mapOf(
            "sub" to BINDING.clientId, "exp" to now.epochSecond + 900, "client_status" to validStatus.claim(),
            "cnf" to mapOf("jwk" to mapOf("kty" to "EC", "crv" to "P-256", "x" to coord(holderKey.w.affineX), "y" to coord(holderKey.w.affineY))),
        )
        val pop = jwt(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation-pop+jwt"),
            mapOf("iss" to BINDING.clientId, "aud" to "https://pid.bg-open-wallet.test", "iat" to now.epochSecond,
                "jti" to encode(ByteArray(16) { 6 })),
            holder.private,
        )
        val leafOnlyWia = jwt(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt",
                "x5c" to listOf(java.util.Base64.getEncoder().encodeToString(leafCert.encoded))),
            wiaClaims,
            leafKey,
        )
        val multiCertWia = jwt(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt",
                "x5c" to listOf(
                    java.util.Base64.getEncoder().encodeToString(leafCert.encoded),
                    java.util.Base64.getEncoder().encodeToString(interCert.encoded),
                )),
            wiaClaims,
            leafKey,
        )
        // Control: clean leaf cert alone succeeds.
        verifyAbcaProof(leafOnlyWia, pop, BINDING, "https://pid.bg-open-wallet.test", now, { _, _ -> true }, { _, _ -> true })
        // Intermediate CA with unsupported critical extension must be rejected.
        check(runCatching {
            verifyAbcaProof(multiCertWia, pop, BINDING, "https://pid.bg-open-wallet.test", now, { _, _ -> true }, { _, _ -> true })
        }.isFailure) { "intermediate CA cert with unsupported critical extension must be rejected" }
    } finally {
        java.nio.file.Files.deleteIfExists(leafCerFile)
        java.nio.file.Files.deleteIfExists(csrFile)
        java.nio.file.Files.deleteIfExists(storeFile)
        java.nio.file.Files.delete(path)
    }
}

private class MinimalJaxRsDelegate : jakarta.ws.rs.ext.RuntimeDelegate() {
    override fun createUriBuilder() = throw UnsupportedOperationException()
    override fun createVariantListBuilder() = throw UnsupportedOperationException()
    override fun <T : Any?> createEndpoint(application: jakarta.ws.rs.core.Application?, endpointType: Class<T>?) = throw UnsupportedOperationException()
    override fun <T : Any?> createHeaderDelegate(type: Class<T>?): HeaderDelegate<T> = object : HeaderDelegate<T> {
        override fun fromString(value: String?): T = throw UnsupportedOperationException()
        override fun toString(value: T): String = value.toString()
    }
    override fun createLinkBuilder() = throw UnsupportedOperationException()
    override fun createEntityPartBuilder(partName: String?) = throw UnsupportedOperationException()
    override fun createConfigurationBuilder() = throw UnsupportedOperationException()
    override fun bootstrap(application: jakarta.ws.rs.core.Application?, configuration: jakarta.ws.rs.SeBootstrap.Configuration?) = throw UnsupportedOperationException()
    override fun bootstrap(clazz: Class<out jakarta.ws.rs.core.Application>?, configuration: jakarta.ws.rs.SeBootstrap.Configuration?) = throw UnsupportedOperationException()

    override fun createResponseBuilder(): jakarta.ws.rs.core.Response.ResponseBuilder = MinimalResponseBuilder()

    private class MinimalResponse(
        private val statusCode: Int,
        private val body: Any?,
        private val headers: jakarta.ws.rs.core.MultivaluedMap<String, Any>,
    ) : jakarta.ws.rs.core.Response() {
        override fun getStatus(): Int = statusCode
        override fun getStatusInfo(): StatusType = Status.fromStatusCode(statusCode)
        override fun getEntity(): Any? = body
        override fun <T : Any?> readEntity(entityType: Class<T>?) = throw UnsupportedOperationException()
        override fun <T : Any?> readEntity(entityType: jakarta.ws.rs.core.GenericType<T>?) = throw UnsupportedOperationException()
        override fun <T : Any?> readEntity(entityType: Class<T>?, annotations: Array<out Annotation>?) = throw UnsupportedOperationException()
        override fun <T : Any?> readEntity(entityType: jakarta.ws.rs.core.GenericType<T>?, annotations: Array<out Annotation>?) = throw UnsupportedOperationException()
        override fun hasEntity(): Boolean = body != null
        override fun bufferEntity(): Boolean = false
        override fun close() = Unit
        override fun getMediaType(): jakarta.ws.rs.core.MediaType? = headers.getFirst("Content-Type") as? jakarta.ws.rs.core.MediaType
        override fun getLanguage(): java.util.Locale? = null
        override fun getLength(): Int = -1
        override fun getAllowedMethods(): MutableSet<String> = mutableSetOf()
        override fun getCookies(): MutableMap<String, jakarta.ws.rs.core.NewCookie> = mutableMapOf()
        override fun getEntityTag(): jakarta.ws.rs.core.EntityTag? = null
        override fun getDate(): java.util.Date? = null
        override fun getLastModified(): java.util.Date? = null
        override fun getLocation(): java.net.URI? = null
        override fun getLinks(): MutableSet<jakarta.ws.rs.core.Link> = mutableSetOf()
        override fun hasLink(relation: String?): Boolean = false
        override fun getLink(relation: String?): jakarta.ws.rs.core.Link? = null
        override fun getLinkBuilder(relation: String?): jakarta.ws.rs.core.Link.Builder? = null
        override fun getMetadata(): jakarta.ws.rs.core.MultivaluedMap<String, Any> = headers
        override fun getStringHeaders(): jakarta.ws.rs.core.MultivaluedMap<String, String> =
            jakarta.ws.rs.core.MultivaluedHashMap<String, String>().also { out ->
                headers.forEach { (k, vals) -> vals.forEach { out.add(k, it.toString()) } }
            }
        override fun getHeaderString(name: String?): String? =
            headers[name]?.joinToString(",") { it.toString() }
    }

    private class MinimalResponseBuilder : jakarta.ws.rs.core.Response.ResponseBuilder() {
        private var statusCode = 200
        private var body: Any? = null
        private val headers = jakarta.ws.rs.core.MultivaluedHashMap<String, Any>()

        override fun build(): jakarta.ws.rs.core.Response = MinimalResponse(statusCode, body, jakarta.ws.rs.core.MultivaluedHashMap(headers))
        override fun clone(): jakarta.ws.rs.core.Response.ResponseBuilder = MinimalResponseBuilder().also {
            it.statusCode = statusCode; it.body = body; it.headers.putAll(headers)
        }
        override fun status(status: Int) = apply { statusCode = status }
        override fun status(status: Int, reasonPhrase: String?) = apply { statusCode = status }
        override fun entity(entity: Any?) = apply { body = entity }
        override fun entity(entity: Any?, annotations: Array<out Annotation>?) = apply { body = entity }
        override fun allow(vararg methods: String?) = this
        override fun allow(methods: MutableSet<String>?) = this
        override fun cacheControl(cacheControl: jakarta.ws.rs.core.CacheControl?) = apply {
            if (cacheControl != null) headers.putSingle("Cache-Control", cacheControl)
        }
        override fun encoding(encoding: String?) = this
        override fun header(name: String?, value: Any?) = apply {
            if (name != null) {
                if (value == null) headers.remove(name) else headers.add(name, value)
            }
        }
        override fun replaceAll(headers: jakarta.ws.rs.core.MultivaluedMap<String, Any>?) = apply {
            this.headers.clear()
            if (headers != null) this.headers.putAll(headers)
        }
        override fun language(language: String?) = this
        override fun language(language: java.util.Locale?) = this
        override fun type(type: jakarta.ws.rs.core.MediaType?) = apply { if (type != null) headers.putSingle("Content-Type", type) }
        override fun type(type: String?) = apply { if (type != null) headers.putSingle("Content-Type", type) }
        override fun variant(variant: jakarta.ws.rs.core.Variant?) = this
        override fun contentLocation(location: java.net.URI?) = this
        override fun cookie(vararg cookies: jakarta.ws.rs.core.NewCookie?) = this
        override fun expires(expires: java.util.Date?) = this
        override fun lastModified(lastModified: java.util.Date?) = this
        override fun location(location: java.net.URI?) = this
        override fun tag(tag: jakarta.ws.rs.core.EntityTag?) = this
        override fun tag(tag: String?) = this
        override fun variants(vararg variants: jakarta.ws.rs.core.Variant?) = this
        override fun variants(variants: MutableList<jakarta.ws.rs.core.Variant>?) = this
        override fun links(vararg links: jakarta.ws.rs.core.Link?) = this
        override fun link(uri: java.net.URI?, rel: String?) = this
        override fun link(uri: String?, rel: String?) = this
    }
}
