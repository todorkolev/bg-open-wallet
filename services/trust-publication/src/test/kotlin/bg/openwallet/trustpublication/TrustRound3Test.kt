package bg.openwallet.trustpublication

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.IOException
import java.math.BigInteger
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private class R3Clock(@Volatile var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId?): Clock = this
    override fun instant(): Instant = now
    fun advance(duration: Duration) {
        now = now.plus(duration)
    }
}

fun runTrustRound3Tests() {
    testEuTrustListPerKeySingleFlight()
    testEuTrustListNegativeCacheBackoff()
    testEuTrustListStaleOnError()
    testXmlTslSequenceHighWaterMark()
    testTrustListVerifierCliExitCodes()
    testLoteHugeSequenceNumberIsolated()
    testLoteCommitTimeRollbackIsolation()
    println(
        "PROOF trust-round3 eu-cache=single-flight+negative-backoff+stale-on-error xml-seq=lotl+tsl+file-store " +
            "cli=exit-2/64 lote=bigint-seq-isolated+commit-rollback-isolated",
    )
}

private fun r3Settings(staleGrace: Duration = Duration.ofHours(1)) = EuTrustListSettings(
    ojUrl = R2_OJ,
    ojCertificates = listOf(R2EuFixtureHolder.fx.oj.cert),
    cacheTtl = Duration.ofMinutes(10),
    staleGrace = staleGrace,
    failureBackoff = Duration.ofSeconds(30),
    failureBackoffMax = Duration.ofMinutes(2),
)

private object R2EuFixtureHolder {
    val fx = R2EuFixture()
    val lotl: ByteArray = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), listOf(R2_OJ, R2_OJ_2019), listOf(r2BgPointer(listOf(fx.bg.cert))))
}

// ---------------------------------------------------------------- M1 per-key single flight

private fun testEuTrustListPerKeySingleFlight() {
    val fx = R2EuFixtureHolder.fx
    val lotl = R2EuFixtureHolder.lotl
    val clock = R3Clock(R2_NOW)
    val bgFetches = AtomicInteger()
    val blockBg = AtomicBoolean(true)
    var entered = CountDownLatch(1)
    var release = CountDownLatch(1)
    val fetch: (URI) -> ByteArray = { uri ->
        when (uri.toString()) {
            PUBLIC_EU_LOTL_URL -> lotl
            R2_BG_URL -> {
                bgFetches.incrementAndGet()
                if (blockBg.get()) {
                    entered.countDown()
                    check(release.await(20, TimeUnit.SECONDS)) { "test fetch was never released" }
                }
                fx.bgTsl
            }
            else -> throw IOException("no fixture")
        }
    }
    val service = EuTrustListService(r3Settings(), fetch, clock)
    service.euLotl()
    val pool = Executors.newFixedThreadPool(8)
    try {
        val futures = (1..8).map { pool.submit<ResolvedEuTrustChain> { service.memberState("BG") } }
        check(entered.await(20, TimeUnit.SECONDS)) { "BG fetch did not start" }
        // While the BG fetch/verify is in flight, the LOTL cache hit and another territory never block.
        val started = System.nanoTime()
        check(service.euLotl().lotl.document.schemeInformation.tslSequenceNumber == 398L)
        r2ExpectChain(EuTrustChainFailure.TERRITORY_POINTER_MISSING) { service.memberState("RO") }
        check(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(5)) { "cache hit blocked behind an in-flight fetch" }
        release.countDown()
        val results = futures.map { it.get(20, TimeUnit.SECONDS) }
        check(bgFetches.get() == 1) { "single flight must fetch BG once, fetched ${bgFetches.get()}" }
        check(results.all { it === results.first() }) { "concurrent callers must share one resolution" }

        // Stale-while-revalidate: after the TTL, a caller arriving during the refresh gets the last good list at once.
        clock.advance(Duration.ofMinutes(11))
        entered = CountDownLatch(1)
        release = CountDownLatch(1)
        val refreshing = pool.submit<ResolvedEuTrustChain> { service.memberState("BG") }
        check(entered.await(20, TimeUnit.SECONDS)) { "BG refresh did not start" }
        val staleStarted = System.nanoTime()
        val served = service.memberState("BG")
        check(Duration.ofNanos(System.nanoTime() - staleStarted) < Duration.ofSeconds(5)) { "stale value not served during refresh" }
        check(served === results.first()) { "stale value must be the last good resolution" }
        release.countDown()
        val refreshed = refreshing.get(20, TimeUnit.SECONDS)
        check(refreshed !== results.first() && bgFetches.get() == 2)
        blockBg.set(false)
        check(service.memberState("BG") === refreshed) { "refreshed value must now be cached" }
    } finally {
        release.countDown()
        pool.shutdownNow()
    }
}

// ---------------------------------------------------------------- M1 negative cache with bounded backoff

private fun testEuTrustListNegativeCacheBackoff() {
    val lotl = R2EuFixtureHolder.lotl
    val clock = R3Clock(R2_NOW)
    val lotlFetches = AtomicInteger()
    val up = AtomicBoolean(false)
    val fetch: (URI) -> ByteArray = { uri ->
        if (uri.toString() == PUBLIC_EU_LOTL_URL) {
            lotlFetches.incrementAndGet()
            if (!up.get()) throw IOException("upstream down")
            lotl
        } else {
            R2EuFixtureHolder.fx.bgTsl
        }
    }
    val handler = EuTrustListHttpHandler(EuTrustListService(r3Settings(), fetch, clock))
    fun render() = handler.render(EuTrustListHttpHandler.Target.EU_LOTL, null)

    check(render().r2Status("LOTL_INVALID") == 502 && lotlFetches.get() == 1)
    // Repeated unauthenticated requests inside the backoff never reach upstream (also via member-state routes).
    repeat(20) { check(render().r2Status("LOTL_INVALID") == 502) }
    check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").r2Status("LOTL_INVALID") == 502)
    check(lotlFetches.get() == 1) { "negative cache must suppress refetch, fetched ${lotlFetches.get()}" }
    clock.advance(Duration.ofSeconds(29))
    render()
    check(lotlFetches.get() == 1)
    // Exponential backoff: 30s, 60s, 120s, then capped at failureBackoffMax (120s).
    clock.advance(Duration.ofSeconds(2))
    render()
    check(lotlFetches.get() == 2)
    clock.advance(Duration.ofSeconds(59))
    render()
    check(lotlFetches.get() == 2) { "second backoff must be 60s" }
    clock.advance(Duration.ofSeconds(2))
    render()
    check(lotlFetches.get() == 3)
    clock.advance(Duration.ofSeconds(119))
    render()
    check(lotlFetches.get() == 3) { "third backoff must be 120s" }
    clock.advance(Duration.ofSeconds(2))
    render()
    check(lotlFetches.get() == 4)
    clock.advance(Duration.ofSeconds(119))
    render()
    check(lotlFetches.get() == 4) { "backoff must stay capped at 120s" }
    clock.advance(Duration.ofSeconds(2))
    render()
    check(lotlFetches.get() == 5)
    // Recovery after the backoff clears the failure state.
    up.set(true)
    clock.advance(Duration.ofSeconds(121))
    check(render().first == 200 && lotlFetches.get() == 6)
    check(render().first == 200 && lotlFetches.get() == 6)
}

// ---------------------------------------------------------------- M1 stale-on-error within bounds

private fun testEuTrustListStaleOnError() {
    val fx = R2EuFixtureHolder.fx
    val lotl = R2EuFixtureHolder.lotl
    val clock = R3Clock(R2_NOW)
    val fetches = AtomicInteger()
    val up = AtomicBoolean(true)
    val fetch: (URI) -> ByteArray = { uri ->
        fetches.incrementAndGet()
        if (!up.get()) throw IOException("upstream outage")
        when (uri.toString()) {
            PUBLIC_EU_LOTL_URL -> lotl
            R2_BG_URL -> fx.bgTsl
            else -> throw IOException("no fixture")
        }
    }
    val handler = EuTrustListHttpHandler(EuTrustListService(r3Settings(staleGrace = Duration.ofHours(1)), fetch, clock))
    val (firstStatus, firstBody) = handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG")
    check(firstStatus == 200 && fetches.get() == 2)

    // Transient outage after the TTL: the last good LOTL and TSL are served; each upstream is tried once.
    up.set(false)
    clock.advance(Duration.ofMinutes(11))
    val (staleStatus, staleBody) = handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG")
    check(staleStatus == 200 && staleBody.contentEquals(firstBody)) { "stale-on-error must serve the last good list" }
    check(fetches.get() == 4) { "one refresh attempt per list, fetched ${fetches.get()}" }
    check(handler.render(EuTrustListHttpHandler.Target.EU_LOTL, null).first == 200)
    check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").first == 200 && fetches.get() == 4)

    // Past the grace bound (TTL + 1h) nothing stale is served any more.
    clock.now = R2_NOW.plus(Duration.ofMinutes(71))
    check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").r2Status("LOTL_INVALID") == 502)

    // Never past the list's own NextUpdate, even with a long grace period.
    val nextUpdate = R2_NOW.plus(Duration.ofDays(30))
    val nearExpiry = R3Clock(nextUpdate.minus(Duration.ofHours(1)))
    up.set(true)
    val longGrace = EuTrustListService(r3Settings(staleGrace = Duration.ofDays(7)), fetch, nearExpiry)
    val loaded = longGrace.euLotl()
    check(loaded.lotl.document.schemeInformation.nextUpdate == nextUpdate)
    up.set(false)
    nearExpiry.now = nextUpdate.minusSeconds(1)
    check(longGrace.euLotl() === loaded) { "stale LOTL must be served before NextUpdate" }
    nearExpiry.now = nextUpdate.plusSeconds(1)
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) { longGrace.euLotl() }
}

// ---------------------------------------------------------------- L3 XML LOTL/TSL high-water marks

private fun testXmlTslSequenceHighWaterMark() {
    val fx = R2EuFixtureHolder.fx
    val uris = listOf(R2_OJ, R2_OJ_2019)
    val pointer = listOf(r2BgPointer(listOf(fx.bg.cert)))
    val lotl398 = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), uris, pointer)
    val lotl397 = r2Lotl(397L, fx.oj, listOf(fx.oj.cert), uris, pointer)
    val lotl398Other = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), uris + "https://example.eu/other", pointer)
    val tsl66 = r2BgTsl(fx.bg, fx.tspCa, sequence = 66L)
    val tsl65 = r2BgTsl(fx.bg, fx.tspCa, sequence = 65L)
    val store = InMemoryXmlTslSequenceStore()

    val chain = EuTrustChainResolver.resolveEuTrustChain(lotl398, R2_OJ, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_BG_URL to tsl66)), R2_NOW, sequenceStore = store)
    check(store.get("EU")?.sequenceNumber == 398L && store.get("BG")?.sequenceNumber == 66L)
    check(store.get("BG")?.sha256DigestHex == chain.memberStateTsl.sha256DigestHex)
    // Same list again is idempotent.
    EuTrustChainResolver.resolveEuTrustChain(lotl398, R2_OJ, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_BG_URL to tsl66)), R2_NOW, sequenceStore = store)

    // An older but still-valid signed LOTL / TSL is refused as a rollback; so is a different list at the same sequence.
    r3ExpectRollback(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(lotl397, R2_OJ, listOf(fx.oj.cert), r2Fetcher(emptyMap()), R2_NOW, sequenceStore = store)
    }
    r3ExpectRollback(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(lotl398Other, R2_OJ, listOf(fx.oj.cert), r2Fetcher(emptyMap()), R2_NOW, sequenceStore = store)
    }
    val verified = EuTrustChainResolver.verifyEuLotl(lotl398, R2_OJ, listOf(fx.oj.cert), r2Fetcher(emptyMap()), R2_NOW, sequenceStore = store)
    r3ExpectRollback(EuTrustChainFailure.MEMBER_STATE_TSL_INVALID) {
        EuTrustChainResolver.resolveMemberState(verified, "BG", r2Fetcher(mapOf(R2_BG_URL to tsl65)), R2_NOW, sequenceStore = store)
    }
    // Without a store (legacy callers) behaviour is unchanged.
    EuTrustChainResolver.resolveMemberState(verified, "BG", r2Fetcher(mapOf(R2_BG_URL to tsl65)), R2_NOW)
    // Atomic advance re-checks: a stale writer cannot regress the mark.
    r3ExpectXmlRollback { store.advance("BG", XmlTslHighWaterMark(65L, "0".repeat(64))) }
    check(store.get("BG")?.sequenceNumber == 66L)

    val dir = Files.createTempDirectory("bgow-r3-xmlseq")
    try {
        val path = dir.resolve("xml-tsl.state")
        // Missing durable state fails closed unless initialisation is explicit.
        r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
            EuTrustChainResolver.verifyEuLotl(lotl398, R2_OJ, listOf(fx.oj.cert), r2Fetcher(emptyMap()), R2_NOW, sequenceStore = FileXmlTslSequenceStore(path))
        }
        EuTrustChainResolver.resolveEuTrustChain(
            lotl398, R2_OJ, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_BG_URL to tsl66)), R2_NOW,
            sequenceStore = FileXmlTslSequenceStore(path, initializeIfMissing = true),
        )
        // A new process (fresh store instance) still refuses the older lists.
        val reopened = FileXmlTslSequenceStore(path)
        check(reopened.get("EU")?.sequenceNumber == 398L && reopened.get("BG")?.sequenceNumber == 66L)
        r3ExpectRollback(EuTrustChainFailure.LOTL_INVALID) {
            EuTrustChainResolver.verifyEuLotl(lotl397, R2_OJ, listOf(fx.oj.cert), r2Fetcher(emptyMap()), R2_NOW, sequenceStore = reopened)
        }
        // Corrupt state fails closed.
        Files.writeString(path, "garbage\n")
        check(runCatching { FileXmlTslSequenceStore(path).get("EU") }.exceptionOrNull() is IOException)

        // The endpoints service is wired to the configured durable store.
        val servicePath = dir.resolve("service.state")
        val settings = r3Settings().copy(sequenceStoreFile = servicePath, initializeSequenceStore = true)
        val sources = mapOf(PUBLIC_EU_LOTL_URL to lotl398, R2_BG_URL to tsl66)
        val handler = EuTrustListHttpHandler(EuTrustListService(settings, r2Fetcher(sources), Clock.fixed(R2_NOW, ZoneOffset.UTC)))
        check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").first == 200)
        check(FileXmlTslSequenceStore(servicePath).get("BG")?.sequenceNumber == 66L)
        val rolledBack = mapOf(PUBLIC_EU_LOTL_URL to lotl397, R2_BG_URL to tsl65)
        val restarted = EuTrustListHttpHandler(EuTrustListService(settings, r2Fetcher(rolledBack), Clock.fixed(R2_NOW, ZoneOffset.UTC)))
        check(restarted.render(EuTrustListHttpHandler.Target.EU_LOTL, null).r2Status("LOTL_INVALID") == 502)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun r3ExpectRollback(expected: EuTrustChainFailure, block: () -> Unit) {
    try {
        block()
    } catch (failure: EuTrustChainException) {
        check(failure.failure == expected) { "expected $expected, got ${failure.failure}: ${failure.message}" }
        val cause = failure.cause
        check(cause is XmlTslVerificationException && cause.reason == XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK) {
            "expected SEQUENCE_NUMBER_ROLLBACK cause, got $cause"
        }
        return
    }
    error("expected rollback refusal but succeeded")
}

private fun r3ExpectXmlRollback(block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    check(failure is XmlTslVerificationException && failure.reason == XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK) { "expected rollback, got $failure" }
}

// ---------------------------------------------------------------- L4 CLI exit codes

private fun testTrustListVerifierCliExitCodes() {
    val fx = R2EuFixtureHolder.fx
    val dir = Files.createTempDirectory("bgow-r3-cli")
    try {
        val lotlFile = dir.resolve("eu-lotl.xml").also { Files.write(it, R2EuFixtureHolder.lotl) }
        val tslFile = dir.resolve("TSL_BG.xml").also { Files.write(it, fx.bgTsl) }
        val ojPem = dir.resolve("oj.pem").also { Files.writeString(it, r2Pem(fx.oj.cert)) }
        val notPem = dir.resolve("not.pem").also { Files.writeString(it, "not a certificate") }
        val garbageLotl = dir.resolve("garbage.xml").also { Files.writeString(it, "<not-xml") }
        val missing = dir.resolve("missing.xml").toString()
        val noNetwork: (URI) -> ByteArray = { throw IOException("network disabled") }
        fun exec(vararg args: String): Pair<Int, List<String>> {
            val lines = mutableListOf<String>()
            val code = TrustListVerifierCli.execute(arrayOf(*args), lines::add, lines::add, noNetwork)
            return code to lines
        }
        val base = arrayOf("--tsl", tslFile.toString(), "--now", R2_NOW.toString())

        check(exec(*base, "--lotl", lotlFile.toString(), "--oj-certs", ojPem.toString()).first == 0)
        // Usage errors: unknown flag, unparsable --now (previously an uncaught DateTimeParseException), bad --oj-certs.
        check(exec("--bogus").first == 64)
        check(exec("--insecure-tofu", "--now", "yesterday").first == 64)
        for (invalidTerritory in listOf("BGR", "EU", "eu", "ſg")) {
            val (code, lines) = exec("--insecure-tofu", "--territory", invalidTerritory)
            check(code == 64 && lines.single().startsWith("usage error: --territory"))
        }
        check(exec(*base, "--lotl", lotlFile.toString(), "--oj-certs", dir.resolve("absent.pem").toString()).first == 64)
        check(exec(*base, "--lotl", lotlFile.toString(), "--oj-certs", notPem.toString()).first == 64)
        // Verification failures: unreadable LOTL file, failing network fetch, unparsable LOTL under --insecure-tofu.
        val (missingCode, missingOut) = exec(*base, "--lotl", missing, "--oj-certs", ojPem.toString())
        check(missingCode == 2 && missingOut.single().startsWith("FAILED: LOTL_INVALID")) { "cli output: $missingOut" }
        check(exec(*base, "--lotl", "https://ec.europa.eu/tools/lotl/eu-lotl.xml", "--oj-certs", ojPem.toString()).first == 2)
        check(exec(*base, "--lotl", garbageLotl.toString(), "--insecure-tofu").first == 2)
        check(exec(*base, "--lotl", garbageLotl.toString(), "--oj-certs", ojPem.toString()).first == 2)
        // Member-state TSL file missing -> fetch failure -> 2, never an uncaught exception.
        check(exec("--tsl", missing, "--now", R2_NOW.toString(), "--lotl", lotlFile.toString(), "--oj-certs", ojPem.toString()).first == 2)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

// ---------------------------------------------------------------- L1 / L2 LoTE

private class R3RsaSigner(subject: String) {
    val pair: KeyPair = KeyPairGenerator.getInstance("RSA").run {
        initialize(2048)
        generateKeyPair()
    }
    val cert: X509Certificate = run {
        val name = X500Name(subject)
        val builder = JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(System.nanoTime()), Date.from(R2_NOW.minus(Duration.ofDays(30))), Date.from(R2_NOW.plus(Duration.ofDays(365))),
            name, pair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(pair.private)))
    }
}

private fun r3MemberStateDoc(territory: String, sequence: Long) = LoteDocument(
    LoteSchemeInformation(
        listType = LoteListTypes.MEMBER_STATE_LOTE,
        schemeTerritory = territory,
        schemeOperatorName = "$territory operator",
        listIssueDateTime = R2_NOW.minus(Duration.ofHours(1)),
        nextUpdate = R2_NOW.plus(Duration.ofDays(7)),
        sequenceNumber = sequence,
    ),
)

private fun r3Lotl(codec: EtsiLoteCodec, signer: R2Signer, sequence: Long, pointers: List<LotePointer>): String {
    val doc = LoteDocument(
        LoteSchemeInformation(
            listType = LoteListTypes.EU_LOTL,
            schemeTerritory = "EU",
            schemeOperatorName = "European Commission",
            listIssueDateTime = R2_NOW.minus(Duration.ofHours(1)),
            nextUpdate = R2_NOW.plus(Duration.ofDays(7)),
            sequenceNumber = sequence,
            pointersToOtherLotes = pointers,
        ),
    )
    return codec.signLote(doc, signer.pair.private, listOf(signer.cert))
}

/** Signs [doc] with RS256 after textually replacing its sequence number with [rawSequence] (e.g. a BigInteger). */
private fun r3RsaLoteWithRawSequence(codec: EtsiLoteCodec, signer: R3RsaSigner, doc: LoteDocument, rawSequence: String): String {
    val template = codec.signLote(doc, signer.pair.private, listOf(signer.cert))
    val (header, payload) = template.split('.')
    val decoder = Base64.getUrlDecoder()
    val encoder = Base64.getUrlEncoder().withoutPadding()
    val json = String(decoder.decode(payload), StandardCharsets.UTF_8)
    val marker = "\"sequence_number\":${doc.schemeInformation.sequenceNumber}"
    check(json.contains(marker)) { "sequence marker missing in payload" }
    val tamperedPayload = encoder.encodeToString(json.replace(marker, "\"sequence_number\":$rawSequence").toByteArray(StandardCharsets.UTF_8))
    val signature = Signature.getInstance("SHA256withRSA").run {
        initSign(signer.pair.private)
        update("$header.$tamperedPayload".toByteArray(StandardCharsets.US_ASCII))
        sign()
    }
    return "$header.$tamperedPayload.${encoder.encodeToString(signature)}"
}

private fun testLoteHugeSequenceNumberIsolated() {
    val codec = EtsiLoteCodec()
    val euSigner = R2Signer("CN=EU LoTL Signer R3, C=BE")
    val bgSigner = R3RsaSigner("CN=BG LoTE Operator R3, C=BG")
    val deSigner = R2Signer("CN=DE LoTE Operator R3, C=DE")
    val bgUrl = "https://trust.egov.bg/eudi/lote-bg.jwt"
    val deUrl = "https://trust.example.de/eudi/lote-de.jwt"

    // Control: the RS256 re-signing helper yields a valid LoTE when the sequence is in range.
    val inRange = r3RsaLoteWithRawSequence(codec, bgSigner, r3MemberStateDoc("BG", 41L), "42")
    check(codec.verifyLote(inRange, listOf(bgSigner.cert), R2_NOW).document.schemeInformation.sequenceNumber == 42L)
    // A validly signed LoTE whose sequence_number exceeds 64 bits is INVALID_PAYLOAD, never truncated.
    val huge = r3RsaLoteWithRawSequence(codec, bgSigner, r3MemberStateDoc("BG", 41L), "123456789012345678901234567890")
    r2ExpectLote(LoteRefusalReason.INVALID_PAYLOAD) { codec.verifyLote(huge, listOf(bgSigner.cert), R2_NOW) }
    val justOver = r3RsaLoteWithRawSequence(codec, bgSigner, r3MemberStateDoc("BG", 41L), "9223372036854775808")
    r2ExpectLote(LoteRefusalReason.INVALID_PAYLOAD) { codec.verifyLote(justOver, listOf(bgSigner.cert), R2_NOW) }

    // In a LoTL resolution only BG fails; DE still resolves.
    val lotl = r3Lotl(
        codec, euSigner, 10L,
        listOf(LotePointer(bgUrl, "BG", listOf(bgSigner.cert.encoded)), LotePointer(deUrl, "DE", listOf(deSigner.cert.encoded))),
    )
    val deLote = codec.signLote(r3MemberStateDoc("DE", 7L), deSigner.pair.private, listOf(deSigner.cert))
    val result = CrossBorderTrustFramework(codec).resolveFromLotl(lotl, listOf(euSigner.cert), R2_NOW) { pointer ->
        if (pointer.schemeTerritory == "BG") huge else deLote
    }
    check(result.failedTerritories == mapOf("BG" to LoteRefusalReason.INVALID_PAYLOAD)) { "failed ${result.failedTerritories}" }
    check(result.memberStateLotes.keys == setOf("DE"))

    // Any unexpected runtime failure from a territory loader is isolated to that territory as INVALID_PAYLOAD.
    val unexpected = CrossBorderTrustFramework(codec).resolveFromLotl(lotl, listOf(euSigner.cert), R2_NOW) { pointer ->
        if (pointer.schemeTerritory == "BG") "x.y.z" else deLote
    }
    check(unexpected.failedTerritories.keys == setOf("BG") && unexpected.memberStateLotes.keys == setOf("DE"))
}

private fun testLoteCommitTimeRollbackIsolation() {
    val codec = EtsiLoteCodec()
    val euSigner = R2Signer("CN=EU LoTL Signer R3b, C=BE")
    val bgSigner = R2Signer("CN=BG LoTE Operator R3b, C=BG")
    val deSigner = R2Signer("CN=DE LoTE Operator R3b, C=DE")
    val pointers = listOf(
        LotePointer("https://trust.egov.bg/eudi/lote-bg.jwt", "BG", listOf(bgSigner.cert.encoded)),
        LotePointer("https://trust.example.de/eudi/lote-de.jwt", "DE", listOf(deSigner.cert.encoded)),
    )
    fun bg(seq: Long) = codec.signLote(r3MemberStateDoc("BG", seq), bgSigner.pair.private, listOf(bgSigner.cert))
    fun de(seq: Long) = codec.signLote(r3MemberStateDoc("DE", seq), deSigner.pair.private, listOf(deSigner.cert))
    val bg5 = bg(5L)
    val de5 = de(5L)
    val lotl1 = r3Lotl(codec, euSigner, 1L, pointers)
    val lotl2 = r3Lotl(codec, euSigner, 2L, pointers)
    val lotl3 = r3Lotl(codec, euSigner, 3L, pointers)

    // Durable path: another instance sharing the store advances BG between this instance's fetch and commit.
    val shared = InMemoryLoteSequenceStore()
    val instanceA = CrossBorderTrustFramework(codec, sequenceStore = shared)
    val instanceB = CrossBorderTrustFramework(codec, sequenceStore = shared)
    instanceA.resolveFromLotl(lotl1, listOf(euSigner.cert), R2_NOW) { if (it.schemeTerritory == "BG") bg5 else de5 }
    instanceB.resolveFromLotl(lotl1, listOf(euSigner.cert), R2_NOW) { if (it.schemeTerritory == "BG") bg5 else de5 }
    instanceA.loadMemberStateLote(bg(7L), listOf(bgSigner.cert), R2_NOW)
    val durable = instanceB.resolveFromLotl(lotl2, listOf(euSigner.cert), R2_NOW) { if (it.schemeTerritory == "BG") bg(6L) else de(6L) }
    check(durable.failedTerritories == mapOf("BG" to LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK)) { "failed ${durable.failedTerritories}" }
    check(durable.memberStateLotes.getValue("DE").document.schemeInformation.sequenceNumber == 6L)
    check(durable.memberStateLotes.getValue("BG").document.schemeInformation.sequenceNumber == 5L) { "BG must keep its last-good list" }
    check(durable.lastGoodTerritories == setOf("BG"))
    val persisted = shared.load()
    check(persisted.lotl?.sequenceNumber == 2L && persisted.territories.getValue("DE").sequenceNumber == 6L)
    check(persisted.territories.getValue("BG").sequenceNumber == 7L) { "durable BG mark must not regress" }

    // In-memory path: the same instance advances BG concurrently (here: while DE is being fetched).
    val instanceC = CrossBorderTrustFramework(codec)
    instanceC.resolveFromLotl(lotl1, listOf(euSigner.cert), R2_NOW) { if (it.schemeTerritory == "BG") bg5 else de5 }
    val concurrent = instanceC.resolveFromLotl(lotl3, listOf(euSigner.cert), R2_NOW) { pointer ->
        if (pointer.schemeTerritory == "BG") {
            bg(6L)
        } else {
            instanceC.loadMemberStateLote(bg(8L), listOf(bgSigner.cert), R2_NOW)
            de(6L)
        }
    }
    check(concurrent.failedTerritories == mapOf("BG" to LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK)) { "failed ${concurrent.failedTerritories}" }
    check(concurrent.memberStateLotes.getValue("BG").document.schemeInformation.sequenceNumber == 8L)
    check(concurrent.memberStateLotes.getValue("DE").document.schemeInformation.sequenceNumber == 6L)
}
