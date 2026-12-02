package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.Deflater
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * H1: IETF Token Status List fetch + verification. The status list token must be an ES256
 * `statuslist+jwt` whose `x5c` chains to a trusted IACA root; every failure is `UNKNOWN`.
 */
class TokenStatusListTest {
    private val now = Instant.parse("2026-11-27T00:00:00Z")
    private val uri = "https://status.example.test/lists/1"
    private val pki = MdocTestPki.create(now)
    private val signerKey = TestX509.p256()
    private val signer = TestX509.issue(
        TestX509.name("Status List Signer"), TestX509.name("Test IACA"), signerKey.public, pki.iacaKey.private, 7,
        now.minusSeconds(86_400), now.plusSeconds(86_400 * 30L), ca = false,
    )

    // 2-bit list: index 0 VALID, index 1 INVALID, index 2 SUSPENDED, index 3 VALID.
    private val statuses = byteArrayOf((0 or (1 shl 2) or (2 shl 4)).toByte(), 0, 0, 0)

    @Test
    fun signedStatusListMapsValidRevokedAndSuspended() {
        val token = token()
        val fetches = AtomicInteger()
        val checker = checker { _, _, _ -> fetches.incrementAndGet(); token }
        assertEquals(CredentialStatus.VALID, checker.status(MsoStatusReference(0, uri), now, pki.iaca))
        assertEquals(CredentialStatus.REVOKED, checker.status(MsoStatusReference(1, uri), now, pki.iaca))
        assertEquals(CredentialStatus.SUSPENDED, checker.status(MsoStatusReference(2, uri), now, pki.iaca))
        assertEquals(CredentialStatus.VALID, checker.status(MsoStatusReference(3, uri), now, pki.iaca))
        assertEquals("verified list is cached until min(exp, iat+ttl)", 1, fetches.get())
        assertEquals(1, checker.cachedListCount())
        // ttl = 600 s: after it lapses the list is fetched again.
        checker.status(MsoStatusReference(0, uri), now.plusSeconds(601), pki.iaca)
        assertEquals(2, fetches.get())
    }

    @Test
    fun expiredBadSignatureWrongSubjectAndUntrustedListsAreUnknown() {
        fun statusWith(token: ByteArray, root: X509Certificate = pki.iaca) =
            HttpTokenStatusListChecker(TokenStatusListVerifier(), fetcher = { _, _, _ -> token })
                .status(MsoStatusReference(0, uri), now, root)

        assertEquals(CredentialStatus.VALID, statusWith(token()))
        assertEquals("expired list", CredentialStatus.UNKNOWN, statusWith(token(iat = now.minusSeconds(7_200), exp = now.minusSeconds(1))))
        assertEquals("future iat", CredentialStatus.UNKNOWN, statusWith(token(iat = now.plusSeconds(3_600), exp = now.plusSeconds(7_200))))
        assertEquals("bad signature", CredentialStatus.UNKNOWN, statusWith(token(tamper = true)))
        assertEquals("wrong sub", CredentialStatus.UNKNOWN, statusWith(token(sub = "https://status.example.test/lists/2")))
        assertEquals("wrong typ", CredentialStatus.UNKNOWN, statusWith(token(typ = "JWT")))
        assertEquals("bits=3", CredentialStatus.UNKNOWN, statusWith(token(bits = 3)))
        assertEquals("untrusted chain", CredentialStatus.UNKNOWN, statusWith(token(), root = MdocTestPki.create(now).iaca))
        val otherKey = TestX509.p256()
        assertEquals("signed by a key other than x5c", CredentialStatus.UNKNOWN, statusWith(token(signingKey = otherKey.private)))
        assertEquals("not a JWS", CredentialStatus.UNKNOWN, statusWith("not-a-token".toByteArray()))

        val verifier = TokenStatusListVerifier()
        assertThrows(StatusListRejected::class.java) { verifier.verify(token(tamper = true), uri, now, pki.iaca) }
    }

    @Test
    fun offlineSnapshotsRequireTheCredentialsOwnIacaAndRemainFresh() {
        val bundle = VerifierStatusListBundle.parse(token().toString(Charsets.US_ASCII))
        val otherIaca = MdocTestPki.create(now, name = "Other trusted IACA").iaca
        bundle.authenticate(listOf(otherIaca, pki.iaca), now)
        val checker = OfflineTokenStatusListChecker { bundle }
        val reference = MsoStatusReference(0, uri)
        assertEquals(CredentialStatus.VALID, checker.status(reference, now, pki.iaca))
        assertEquals(CredentialStatus.REVOKED, checker.status(reference.copy(index = 1), now, pki.iaca))
        assertEquals(CredentialStatus.SUSPENDED, checker.status(reference.copy(index = 2), now, pki.iaca))
        assertEquals(CredentialStatus.UNKNOWN, checker.status(reference.copy(index = Long.MAX_VALUE), now, pki.iaca))
        assertEquals(CredentialStatus.UNKNOWN, checker.status(reference, now, otherIaca))
        assertEquals(CredentialStatus.UNKNOWN, checker.status(reference, now.plusSeconds(540), pki.iaca))
        assertEquals(CredentialStatus.UNKNOWN, checker.status(reference, now.plusSeconds(3_600), pki.iaca))
        assertEquals(CredentialStatus.UNKNOWN, OfflineTokenStatusListChecker { null }.status(reference, now, pki.iaca))
    }

    @Test
    fun offlineBundleRejectsInvalidSnapshotStructureBeforeAuthentication() {
        val first = token().toString(Charsets.US_ASCII)
        val secondUri = "https://status.example.test/lists/2"
        val second = token(sub = secondUri).toString(Charsets.US_ASCII)
        val bundle = VerifierStatusListBundle.parse("$first\r\n$second\r\n")
        requireNotNull(bundle.snapshot(uri))
        requireNotNull(bundle.snapshot(secondUri))
        for (invalid in listOf(
            "$first\n \n$second", "$first\n$first", "e30.YQ.c2ln",
            "a.${first.substringAfter('.')}", "${first.substringBeforeLast('.')}.a",
        )) {
            assertThrows(RuntimeException::class.java) { VerifierStatusListBundle.parse(invalid) }
        }
    }

    @Test
    fun offlineBundleRejectsTheSameDuplicateNestedMemberAsProvisioning() {
        val fixture = requireNotNull(javaClass.getResource("/duplicate-status-list-member.jws")).readText(Charsets.US_ASCII)
        val refusal = assertThrows(IllegalArgumentException::class.java) { VerifierStatusListBundle.parse(fixture) }
        assertEquals("duplicate JSON key", refusal.message)
    }

    @Test
    fun offlineBundleRejectsTheSameUtf8BomPayloadAsProvisioning() {
        val fixture = requireNotNull(javaClass.getResource("/bom-status-list-payload.jws")).readText(Charsets.US_ASCII)
        val refusal = assertThrows(IllegalArgumentException::class.java) { VerifierStatusListBundle.parse(fixture) }
        assertEquals("unsupported JSON value", refusal.message)

        val valid = token().toString(Charsets.US_ASCII)
        val fileRefusal = assertThrows(IllegalArgumentException::class.java) { VerifierStatusListBundle.parse("\uFEFF$valid") }
        assertEquals("Expected one compact JWS per line", fileRefusal.message)
    }

    @Test
    fun transportFailuresAndNonHttpsReferencesAreUnknown() {
        val failing = checker { _, _, _ -> throw StatusListRejected("down") }
        assertEquals(CredentialStatus.UNKNOWN, failing.status(MsoStatusReference(0, uri), now, pki.iaca))
        val neverCalled = checker { _, _, _ -> error("must not fetch non-HTTPS references") }
        assertEquals(CredentialStatus.UNKNOWN, neverCalled.status(MsoStatusReference(0, "http://status.example.test/lists/1"), now, pki.iaca))
        assertEquals(CredentialStatus.UNKNOWN, neverCalled.status(MsoStatusReference(0, "https://status.example.test/l#frag"), now, pki.iaca))
        assertEquals(0, failing.cachedListCount())
    }

    @Test
    fun httpsFetcherEnforcesSchemeMediaTypeSizeAndDeadline() {
        assertThrows(StatusListRejected::class.java) {
            HttpsStatusListFetcher().fetch(URI("http://status.example.test/lists/1"), 1024, Duration.ofSeconds(1))
        }
        val tlsKey = TestX509.p256()
        val tlsName = TestX509.name("localhost")
        val tlsCert = TestX509.issue(tlsName, tlsName, tlsKey.public, tlsKey.private, 9, now.minusSeconds(86_400 * 365L), now.plusSeconds(86_400 * 3650L), ca = false)
        val password = "test".toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("tls", tlsKey.private, password, arrayOf(tlsCert))
        }
        val serverContext = SSLContext.getInstance("TLS").apply {
            init(KeyManagerFactory.getInstance("SunX509").apply { init(keyStore, password) }.keyManagers, null, null)
        }
        val trustStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("tls", tlsCert)
        }
        val clientContext = SSLContext.getInstance("TLS").apply {
            init(null, TrustManagerFactory.getInstance("PKIX").apply { init(trustStore) }.trustManagers, null)
        }
        val token = token()
        val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.httpsConfigurator = HttpsConfigurator(serverContext)
        fun route(path: String, type: String, body: ByteArray, dripMs: Long = 0) = server.createContext(path) { exchange ->
            exchange.responseHeaders.add("Content-Type", type)
            exchange.sendResponseHeaders(200, 0)
            exchange.responseBody.use { out ->
                if (dripMs == 0L) out.write(body) else body.forEach { out.write(it.toInt()); out.flush(); Thread.sleep(dripMs) }
            }
        }
        route("/ok", "application/statuslist+jwt", token)
        route("/html", "text/html", token)
        route("/big", "application/statuslist+jwt", ByteArray(4096) { 'a'.code.toByte() })
        route("/drip", "application/statuslist+jwt", ByteArray(64) { 'a'.code.toByte() }, dripMs = 100)
        server.start()
        try {
            val fetcher = HttpsStatusListFetcher(clientContext.socketFactory, hostnameVerifier = { _, _ -> true })
            val host = InetAddress.getLoopbackAddress().hostAddress.let { if (it.contains(':')) "[$it]" else it }
            val base = "https://$host:${server.address.port}"
            assertTrue(fetcher.fetch(URI("$base/ok"), 1 shl 20, Duration.ofSeconds(10)).contentEquals(token))
            assertThrows(StatusListRejected::class.java) { fetcher.fetch(URI("$base/html"), 1 shl 20, Duration.ofSeconds(10)) }
            assertThrows(StatusListRejected::class.java) { fetcher.fetch(URI("$base/big"), 1024, Duration.ofSeconds(10)) }
            val started = System.nanoTime()
            assertThrows(StatusListRejected::class.java) { fetcher.fetch(URI("$base/drip"), 1 shl 20, Duration.ofMillis(800)) }
            assertTrue("slow-drip responses are cut at the total deadline", Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(5))
            val viaChecker = HttpTokenStatusListChecker(TokenStatusListVerifier(), fetcher)
            val okUri = "$base/ok"
            assertEquals(CredentialStatus.UNKNOWN, viaChecker.status(MsoStatusReference(0, okUri), now, pki.iaca)) // sub mismatch
        } finally {
            server.stop(0)
        }
    }

    private fun checker(fetcher: StatusListFetcher) =
        HttpTokenStatusListChecker(TokenStatusListVerifier(), fetcher = fetcher)

    private fun token(
        sub: String = uri,
        iat: Instant = now.minusSeconds(60),
        exp: Instant = now.plusSeconds(3_600),
        bits: Int = 2,
        typ: String = "statuslist+jwt",
        tamper: Boolean = false,
        signingKey: PrivateKey = signerKey.private,
    ): ByteArray {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val x5c = Base64.getEncoder().encodeToString(signer.encoded)
        val header = """{"alg":"ES256","typ":"$typ","x5c":["$x5c"]}"""
        val lst = b64.encodeToString(zlib(statuses))
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"status_list":{"bits":$bits,"lst":"$lst"},"sub":"$sub","ttl":600}"""
        val input = b64.encodeToString(header.toByteArray()) + "." + b64.encodeToString(payload.toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(signingKey)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val signature = TestX509.derToP1363(der).also { if (tamper) it[0] = (it[0].toInt() xor 1).toByte() }
        return "$input.${b64.encodeToString(signature)}".toByteArray(Charsets.US_ASCII)
    }

    private fun zlib(data: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(256)
        while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer))
        deflater.end()
        return out.toByteArray()
    }
}
