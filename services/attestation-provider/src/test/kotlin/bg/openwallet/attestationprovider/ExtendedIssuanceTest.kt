package bg.openwallet.attestationprovider

import bg.openwallet.validationservice.ValidationOutcome
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.zip.Inflater
import tools.jackson.databind.node.ObjectNode

internal fun runExtendedIssuanceTests() {
    testListenerAuthorityAndStatusOriginValidation()
    testMismatchedExtendedStatusSignerPrivateKeyRejected()
    testExtendedStatusSignerRejectsCaAndInvalidKeyUsage()
    testCachedExtendedStatusTokenExpiresWithSignerCertificate()
    testExtendedStatusHttpCacheControlClampedToSignerNotAfter()
    testExtendedRecordProviderFactory()
    testFileExtendedStatusStoreRestartWithoutCollisions()
    testConcurrentExtendedStatusAllocatorsPreserveBothAllocations()
    testConcurrentAttestationStateStoresPreserveBothNonces()
    testLegacyV1ReusedSlotDelayedRevocationDoesNotInvalidateReplacement()
    testExtendedPreconditionsLeaveNonceAndDpopUnconsumed()
    testExtendedRedemptionDeadlines()
    testStatusReservationFailureLeavesProofUsable()
    testExtendedDefaultPortAuthority()
    testMalformedExtendedAuthorityRejected()
    testExtendedIssuanceStatusPublicationEndToEnd()
}

private fun refusedWith(block: () -> Unit): Throwable? = runCatching(block).exceptionOrNull()

private fun testListenerAuthorityAndStatusOriginValidation() {
    val defaults = attestationListenerFromEnvironment(mapOf("BGOW_ATTEST_PORT" to "8080"))
    check(defaults.bindAddress.isLoopbackAddress && defaults.port == 8080)
    val nonLoopback = mapOf("BGOW_ATTEST_PORT" to "8443", "BGOW_ATTEST_BIND_HOST" to "0.0.0.0")
    check(refusedWith { attestationListenerFromEnvironment(nonLoopback) } is IllegalArgumentException)
    val any = attestationListenerFromEnvironment(nonLoopback + ("BGOW_ATTEST_TRUSTED_PROXY_CIDRS" to "none"))
    check(any.bindAddress.isAnyLocalAddress && any.port == 8443)
    check(attestationListenerFromEnvironment(mapOf("BGOW_ATTEST_PORT" to "1", "BGOW_ATTEST_BIND_HOST" to "::1")).bindAddress == InetAddress.ofLiteral("::1"))
    for (port in listOf(null, "", "0", "65536", "-1", "80a", "08080", " ")) {
        val env = buildMap { if (port != null) put("BGOW_ATTEST_PORT", port) }
        check(refusedWith { attestationListenerFromEnvironment(env) } is IllegalArgumentException) { "port $port must be refused" }
    }
    for (host in listOf("", "attest.example.test", "256.1.1.1", "1.2.3.4:80")) {
        check(refusedWith {
            attestationListenerFromEnvironment(mapOf("BGOW_ATTEST_PORT" to "8080", "BGOW_ATTEST_BIND_HOST" to host))
        } is IllegalArgumentException) { "bind host '$host' must be refused" }
    }

    for (good in listOf("attest.bg-open-wallet.test", "attest.example.bg:8443", "localhost")) check(requireAuthority(good) == good)
    for (bad in listOf("", "Attest.example.bg", "127.0.0.1", "attest.example.bg:0", "attest.example.bg:65536", "user@attest", "a/b",
        "attest.example.bg.", "-attest.example", "[::1]:443")) {
        check(refusedWith { requireAuthority(bad) } is IllegalArgumentException) { "authority '$bad' must be refused" }
    }
    for (good in listOf("https://status.example.bg", "https://attest.example.bg:8443")) check(requireStatusBaseUri(good) == good)
    for (bad in listOf("http://status.example.bg", "https://status.example.bg/", "https://status.example.bg/status", "https://u@status.example.bg",
        "https://status.example.bg?x=1", "https://status.example.bg#f", "status.example.bg", "https:///x",
        "https://status.example.bg:0", "https://status.example.bg:65536", "https://status.example.bg:99999",
        "https://status.example.bg:2147483648", "https://status.example.bg:", "https://status.example.bg:0443")) {
        check(refusedWith { requireStatusBaseUri(bad) } is IllegalArgumentException) { "status origin '$bad' must be refused" }
    }
}

private fun testExtendedRecordProviderFactory() {
    val now = Instant.parse("2026-06-01T10:00:00Z")
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    check(refusedWith { extendedRecordProviderFromEnvironment(mapOf("BGOW_ENVIRONMENT" to "produciton"), clock) }
        is IllegalArgumentException)
    val today = LocalDate.ofInstant(now, ZoneOffset.UTC)

    // Unconfigured: the fail-closed provider refuses every lookup as an unavailable source (never "not found").
    val unconfigured = extendedRecordProviderFromEnvironment(emptyMap(), clock)
    check(unconfigured === UnavailableAuthoritativeExtendedRecordProvider)
    check(refusedWith { unconfigured.resolveMdlRecord("s", "j", "r") } is ExtendedRecordSourceUnavailable)
    check(refusedWith { unconfigured.resolveEhicRecord("s", "j", "r") } is ExtendedRecordSourceUnavailable)

    // FIXTURE: deterministic synthetic records outside production only.
    val fixture = extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "fixture"), clock)
    check(fixture is FixtureAuthoritativeExtendedRecordProvider)
    val mdl = checkNotNull(fixture.resolveMdlRecord("subject-a", "jti", "run"))
    check(mdl == fixture.resolveMdlRecord("subject-a", "other-jti", "run") && mdl != fixture.resolveMdlRecord("subject-b", "jti", "run"))
    check(mdl.expiryDate.isAfter(today) && mdl.drivingPrivileges.single().vehicleCategoryCode == "B")
    check(checkNotNull(fixture.resolveEhicRecord("subject-a", "jti", "run")).dateOfExpiry.isAfter(today))
    check(fixture.resolveMdlRecord(" ", "jti", "run") == null)
    for (environment in listOf("production", "PRODUCTION", "prod")) {
        check(refusedWith {
            extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FIXTURE", "BGOW_ENVIRONMENT" to environment), clock)
        } is IllegalArgumentException) { "FIXTURE must be refused in $environment" }
    }
    check(refusedWith { extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "BOGUS"), clock) } is IllegalArgumentException)
    check(refusedWith { extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FILE"), clock) } is IllegalArgumentException)
    check(refusedWith { extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "HTTP"), clock) } is IllegalArgumentException)
    for (url in listOf("http://records.example.bg", "https://u:p@records.example.bg", "https://records.example.bg?q=1",
        "https://records.example.bg:2147483648", "https://records.example.bg:", "not a uri")) {
        check(refusedWith {
            extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "HTTP", "BGOW_ATTEST_EXTENDED_RECORD_URL" to url), clock)
        } is IllegalArgumentException) { "record URL $url must be refused" }
    }
    check(extendedRecordProviderFromEnvironment(
        mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "HTTP", "BGOW_ATTEST_EXTENDED_RECORD_URL" to "https://records.example.bg/v1", "BGOW_ENVIRONMENT" to "production"),
        clock,
    ) is HttpAuthoritativeExtendedRecordProvider)

    // FILE: strict JSON loaded and validated at startup; unknown subjects resolve to "no record".
    val directory = Files.createTempDirectory("attest-extended-records")
    try {
        val record = MdlSourceRecord("ИВАНОВА", "МАРИЯ", LocalDate.of(1990, 2, 3), today.minusYears(2), today.plusYears(8),
            documentNumber = "BG1234567", drivingPrivileges = listOf(DrivingPrivilegeRecord("AM", today.minusYears(2), today.plusYears(8), listOf("78"))),
            portrait = SAMPLE_PORTRAIT)
        val ehic = EhicSourceRecord("9002031234", documentNumber = "80100000000000000001", dateOfIssuance = today.minusDays(3), dateOfExpiry = today.plusYears(2))
        val root = JSON.createObjectNode()
        root.set("records", JSON.createArrayNode()
            .add(JSON.createObjectNode().put("subject", "subject-file").also {
                it.set("mdl", ExtendedRecordJson.encodeMdl(record))
                it.set("ehic", ExtendedRecordJson.encodeEhic(ehic))
            })
            .add(JSON.createObjectNode().put("subject", "ehic-only").also { it.set("ehic", ExtendedRecordJson.encodeEhic(ehic)) }))
        val file = directory.resolve("records.json").also { Files.write(it, Jcs.encode(root)) }
        val provider = extendedRecordProviderFromEnvironment(
            mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FILE", "BGOW_ATTEST_EXTENDED_RECORD_FILE" to file.toString(), "BGOW_ENVIRONMENT" to "production"),
            clock,
        )
        check(provider is FileAuthoritativeExtendedRecordProvider)
        check(provider.resolveMdlRecord("subject-file", "j", "r") == record && provider.resolveEhicRecord("subject-file", "j", "r") == ehic)
        check(provider.resolveMdlRecord("ehic-only", "j", "r") == null && provider.resolveEhicRecord("unknown", "j", "r") == null)

        fun rejectsFile(content: String) {
            val bad = directory.resolve("bad.json").also { Files.writeString(it, content) }
            check(refusedWith { FileAuthoritativeExtendedRecordProvider(bad) } is IllegalArgumentException) { "record file must be refused: $content" }
        }
        rejectsFile("[]")
        rejectsFile("""{"records":[{"subject":"x"}]}""")
        rejectsFile("""{"records":[{"subject":"x","ehic":{"document_number":"1"}}]}""")
        rejectsFile("""{"records":[],"extra":1}""")
        val duplicated = JSON.createObjectNode().also { node ->
            node.set("records", JSON.createArrayNode()
                .add(JSON.createObjectNode().put("subject", "d").also { it.set("ehic", ExtendedRecordJson.encodeEhic(ehic)) })
                .add(JSON.createObjectNode().put("subject", "d").also { it.set("ehic", ExtendedRecordJson.encodeEhic(ehic)) }))
        }
        rejectsFile(String(Jcs.encode(duplicated)))
        val invalidCategory = ExtendedRecordJson.encodeMdl(record).also { node ->
            (node["driving_privileges"][0] as tools.jackson.databind.node.ObjectNode).put("vehicle_category_code", "ZZ")
        }
        rejectsFile(String(Jcs.encode(JSON.createObjectNode().also { node ->
            node.set("records", JSON.createArrayNode().add(JSON.createObjectNode().put("subject", "z").also { it.set("mdl", invalidCategory) }))
        })))
        check(refusedWith { FileAuthoritativeExtendedRecordProvider(directory.resolve("missing.json")) } is IllegalArgumentException)
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private class SteppingClock(@Volatile var now: Instant) : Clock() {
    override fun getZone() = ZoneOffset.UTC
    override fun withZone(zone: java.time.ZoneId?): Clock = this
    override fun instant(): Instant = now
}

private fun testFileExtendedStatusStoreRestartWithoutCollisions() {
    val directory = Files.createTempDirectory("attest-extended-status")
    try {
        val clock = SteppingClock(Instant.parse("2026-06-01T10:00:00Z"))
        val path = directory.resolve("nested").resolve("extended-status.jcs")
        val base = "https://attest.example.bg"
        fun open(runId: String = "run-1", origin: String = base) = ExtendedCredentialStatusAllocator(
            runId = runId, shards = 2, statusBaseUri = origin, entriesPerList = 8,
            persistence = FileExtendedStatusStore(path, runId, origin),
        )
        val validUntil = clock.now.plusSeconds(3600)
        val first = open()
        val before = (1..10).map { first.allocate("mdl", validUntil) }
        val ehic = first.allocate("ehic", validUntil)
        check(ehic.uri.startsWith("$base/status/run-1/extended/ehic/list-"))
        check(first.revoke(before[3]))
        check(!first.revoke("$base/status/run-1/extended/mdl/list-9", 0, validUntil) && !first.revoke("https://evil.example/status/run-1/extended/mdl/list-1", 0, validUntil))
        // The persisted file is canonical JCS, written atomically (only the data file and sibling lock remain).
        val persisted = Files.readAllBytes(path)
        Jcs.requireExact(persisted, JSON.readTree(persisted))
        check(Files.list(path.parent).use { files -> files.map { it.fileName.toString() }.toList().toSet() } ==
            setOf("extended-status.jcs", "extended-status.jcs.lock"))

        // Restart: the reloaded allocator never hands out an index that is still allocated.
        val restarted = open()
        check(restarted.allocatedCount() == 11 && restarted.entry("mdl", before[3].uri.substringAfterLast('/'), before[3].index)?.revoked == true)
        val after = (1..6).map { restarted.allocate("mdl", validUntil) }
        val original = before + after
        val all = original.map { it.uri to it.index }
        check(all.toSet().size == 16) { "status index collision across restart: $all" }
        val packed = restarted.packed("mdl", before[3].uri.substringAfterLast('/')).first
        check(packed[before[3].index / 8].toInt() and (1 shl (before[3].index % 8)) != 0)

        clock.now = validUntil
        check(original.none { clock.instant().isBefore(it.validUntil) })
        val replacement = restarted.allocate("mdl", clock.instant().plusSeconds(3600))
        val replacementList = replacement.uri.substringAfterLast('/')
        check(replacementList == "list-3" && all.none { it.first == replacement.uri })
        val expired = original.first { it.index == replacement.index && it != before[3] }
        val expiredList = expired.uri.substringAfterLast('/')

        val rolledOver = open()
        check(rolledOver.allocatedCount() == 18 && rolledOver.isKnownList("mdl", replacementList))
        check(!rolledOver.isKnownList("ehic", replacementList))
        check(rolledOver.entry("mdl", expiredList, expired.index)?.revoked == false)
        check(rolledOver.revoke(expired))
        val reloaded = open()
        check(reloaded.entry("mdl", expiredList, expired.index)?.revoked == true)
        val replacementBits = reloaded.packed("mdl", replacementList).first
        check(replacementBits[replacement.index / 8].toInt() and (1 shl (replacement.index % 8)) == 0)
        val filled = List(7) { reloaded.allocate("mdl", replacement.validUntil) }
        check((filled + replacement).all { it.uri == replacement.uri })
        check((filled + replacement).map { it.index }.toSet().size == 8)
        check(open().allocate("mdl", replacement.validUntil).uri.endsWith("/list-4"))

        // A store bound to another run or status origin is never reused.
        check(refusedWith { open(runId = "run-2") } is IllegalStateException)
        check(refusedWith { open(origin = "https://other.example.bg") } is IllegalStateException)
        val legacy = (JSON.readTree(persisted) as ObjectNode).apply {
            put("version", 1)
            remove("sealed_through")
        }
        Files.write(path, Jcs.encode(legacy))
        val upgraded = open()
        check(upgraded.entry("mdl", before[3].uri.substringAfterLast('/'), before[3].index)?.revoked == true)
        check(upgraded.allocate("mdl", replacement.validUntil).uri.endsWith("/list-3"))
        check(open().allocate("ehic", replacement.validUntil).uri.endsWith("/list-3"))
        Files.writeString(path, String(persisted).replace("{", "{ "))
        check(refusedWith { open() } is IllegalStateException)
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testConcurrentExtendedStatusAllocatorsPreserveBothAllocations() {
    val directory = Files.createTempDirectory("attest-extended-status-concurrent")
    try {
        val now = Instant.parse("2026-06-01T10:00:00Z")
        val clock = SteppingClock(now)
        val path = directory.resolve("shared-extended-status.jcs")
        val runId = "run-shared"
        val base = "https://attest.example.bg"
        fun open() = ExtendedCredentialStatusAllocator(
            runId = runId, shards = 2, statusBaseUri = base, entriesPerList = 8,
            persistence = FileExtendedStatusStore(path, runId, base),
        )
        val first = open()
        val second = open()
        val validUntil = now.plusSeconds(3600)

        val mdl = first.allocate("mdl", validUntil)
        val ehic = second.allocate("ehic", validUntil)
        val mdlList = mdl.uri.substringAfterLast('/')
        val ehicList = ehic.uri.substringAfterLast('/')

        // Both instances and a freshly reopened instance see both allocations.
        val reopened = open()
        for (instance in listOf(first, second, reopened)) {
            check(instance.allocatedCount() == 2) { "expected 2 allocations, got ${instance.allocatedCount()}" }
            check(instance.entry("mdl", mdlList, mdl.index)?.validUntil == validUntil)
            check(instance.entry("ehic", ehicList, ehic.index)?.validUntil == validUntil)
        }

        // Cross-instance status-list publisher cache invalidates immediately when another instance revokes on disk.
        val statusSignerPki = buildIssuerCertPair("Shared-Status", now)
        val publisherOnFirst = ExtendedStatusListPublisher(
            runId = runId,
            issuerIdentifier = base,
            allocator = first,
            clock = clock,
            teardown = now.plusSeconds(86_400),
            statusSigner = ExtendedStatusSigner(statusSignerPki.leafKey, listOf(statusSignerPki.leafCert.encoded)),
            documentSigners = emptyMap(),
        )
        val beforeRevokeToken = publisherOnFirst.publish(ExtendedCredentialKind.MDL, mdlList)
        check(first.packed("mdl", mdlList).first[mdl.index / 8].toInt() and (1 shl (mdl.index % 8)) == 0)

        // Revoke mDL via instance 2 and EHIC via instance 1; both revocations persist and invalidate caches.
        check(second.revoke(mdl))
        val afterRevokeToken = publisherOnFirst.publish(ExtendedCredentialKind.MDL, mdlList)
        check(afterRevokeToken != beforeRevokeToken) { "publisher cache failed to invalidate after peer revocation" }
        check(first.packed("mdl", mdlList).first[mdl.index / 8].toInt() and (1 shl (mdl.index % 8)) != 0)

        check(first.revoke(ehic))
        val finalReopened = open()
        check(finalReopened.allocatedCount() == 2)
        check(finalReopened.entry("mdl", mdlList, mdl.index)?.revoked == true)
        check(finalReopened.entry("ehic", ehicList, ehic.index)?.revoked == true)
        check(second.entry("ehic", ehicList, ehic.index)?.revoked == true)
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testMismatchedExtendedStatusSignerPrivateKeyRejected() {
    val now = Instant.parse("2026-06-01T10:00:00Z")
    val statusPki = buildIssuerCertPair("Status-Key-Mismatch", now)
    val otherKey = generateEcP256()
    val mismatchedPair = KeyPair(statusPki.leafKey.public, otherKey.private)

    // Matching certificate + public key paired with a different private key must fail closed immediately.
    check(refusedWith {
        ExtendedStatusSigner(mismatchedPair, listOf(statusPki.leafCert.encoded))
    } is IllegalArgumentException) { "ExtendedStatusSigner must reject a mismatched private key" }

    val env = mapOf(
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(statusPki.leafKey.public.encoded),
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PRIVATE_KEY_PKCS8" to Base64.getEncoder().encodeToString(otherKey.private.encoded),
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_CERTIFICATE_DER" to Base64.getEncoder().encodeToString(statusPki.leafCert.encoded),
    )
    check(refusedWith {
        configuredExtendedStatusSigner(env)
    } is IllegalArgumentException) { "configuredExtendedStatusSigner must reject a mismatched private key" }

    // Matching private key succeeds.
    val validEnv = env + ("BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PRIVATE_KEY_PKCS8" to
        Base64.getEncoder().encodeToString(statusPki.leafKey.private.encoded))
    check(configuredExtendedStatusSigner(validEnv) != null)
}

private fun buildStatusTestCertificate(
    keyPair: KeyPair,
    notBefore: Instant,
    notAfter: Instant,
    isCa: Boolean,
    keyUsageBits: Int?,
): X509Certificate {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val name = X500Name("CN=BGOW Status Test Cert")
    val builder = JcaX509v3CertificateBuilder(
        name, BigInteger.valueOf(42), Date.from(notBefore), Date.from(notAfter), name, keyPair.public,
    )
    builder.addExtension(Extension.basicConstraints, true, if (isCa) BasicConstraints(0) else BasicConstraints(false))
    if (keyUsageBits != null) {
        builder.addExtension(Extension.keyUsage, true, KeyUsage(keyUsageBits))
    }
    return JcaX509CertificateConverter().setProvider("BC").getCertificate(
        builder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(keyPair.private)),
    )
}

private fun testExtendedStatusSignerRejectsCaAndInvalidKeyUsage() {
    val now = Instant.parse("2026-06-01T10:00:00Z")
    val statusPki = buildIssuerCertPair("Status-CA-Reject", now)
    // CA certificate with keyCertSign + cRLSign must be rejected both directly and via environment loader.
    check(refusedWith {
        ExtendedStatusSigner(statusPki.rootKey, listOf(statusPki.rootCert.encoded))
    } is IllegalArgumentException) { "ExtendedStatusSigner must reject a CA certificate" }
    val caEnv = mapOf(
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PUBLIC_KEY_X509" to Base64.getEncoder().encodeToString(statusPki.rootKey.public.encoded),
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_PRIVATE_KEY_PKCS8" to Base64.getEncoder().encodeToString(statusPki.rootKey.private.encoded),
        "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_CERTIFICATE_DER" to Base64.getEncoder().encodeToString(statusPki.rootCert.encoded),
    )
    check(refusedWith { configuredExtendedStatusSigner(caEnv) } is IllegalArgumentException) {
        "configuredExtendedStatusSigner must reject a CA certificate"
    }

    val key = generateEcP256()
    val noKeyUsage = buildStatusTestCertificate(key, now.minusSeconds(60), now.plusSeconds(3600), isCa = false, keyUsageBits = null)
    val wrongKeyUsage = buildStatusTestCertificate(key, now.minusSeconds(60), now.plusSeconds(3600), isCa = false, keyUsageBits = KeyUsage.keyEncipherment)
    val certSignLeaf = buildStatusTestCertificate(key, now.minusSeconds(60), now.plusSeconds(3600), isCa = false, keyUsageBits = KeyUsage.digitalSignature or KeyUsage.keyCertSign)
    val caWithDigitalSig = buildStatusTestCertificate(key, now.minusSeconds(60), now.plusSeconds(3600), isCa = true, keyUsageBits = KeyUsage.digitalSignature)
    for (badCert in listOf(noKeyUsage, wrongKeyUsage, certSignLeaf, caWithDigitalSig)) {
        check(refusedWith { ExtendedStatusSigner(key, listOf(badCert.encoded)) } is IllegalArgumentException) {
            "ExtendedStatusSigner must reject certificate with basicConstraints=${badCert.basicConstraints}, keyUsage=${badCert.keyUsage?.contentToString()}"
        }
    }
    val validLeaf = buildStatusTestCertificate(key, now.minusSeconds(60), now.plusSeconds(3600), isCa = false, keyUsageBits = KeyUsage.digitalSignature)
    check(ExtendedStatusSigner(key, listOf(validLeaf.encoded)).leaf().encoded.contentEquals(validLeaf.encoded))
}

private fun testCachedExtendedStatusTokenExpiresWithSignerCertificate() {
    val now = Instant.parse("2026-06-01T10:00:00Z")
    val certNotAfter = now.plusSeconds(10)
    val clock = SteppingClock(now)
    val key = generateEcP256()
    val shortLivedCert = buildStatusTestCertificate(
        keyPair = key,
        notBefore = now.minusSeconds(60),
        notAfter = certNotAfter,
        isCa = false,
        keyUsageBits = KeyUsage.digitalSignature,
    )
    val allocator = ExtendedCredentialStatusAllocator(runId = "run-expiring-signer", shards = 2, clock = clock)
    val publisher = ExtendedStatusListPublisher(
        runId = "run-expiring-signer",
        issuerIdentifier = DEFAULT_ATTESTATION_ISSUER_ID,
        allocator = allocator,
        clock = clock,
        teardown = now.plusSeconds(86_400),
        statusSigner = ExtendedStatusSigner(key, listOf(shortLivedCert.encoded)),
        documentSigners = emptyMap(),
    )

    val initialToken = publisher.publish(ExtendedCredentialKind.MDL, "list-1")
    val verified = verifyStatusListToken(initialToken, shortLivedCert, allocator.listUri("mdl", "list-1"), now)
    check(verified.payload["exp"].asLong() <= certNotAfter.epochSecond) {
        "issued status token exp (${verified.payload["exp"].asLong()}) exceeded signer cert notAfter (${certNotAfter.epochSecond})"
    }
    check(verified.payload["exp"].asLong() == certNotAfter.epochSecond)
    check(verified.payload["ttl"].asLong() <= 10L)

    // Still valid 5s later (cache hit), with remaining TTL clamped to 5s.
    clock.now = now.plusSeconds(5)
    val cachedHit = publisher.publishWithTtl(ExtendedCredentialKind.MDL, "list-1")
    check(cachedHit.compact == initialToken && cachedHit.ttlSeconds <= 5L)

    // At the exact certificate notAfter boundary, BOTH requireAvailable and publish MUST refuse consistently.
    clock.now = certNotAfter
    val boundaryRequireError = refusedWith { publisher.requireAvailable(ExtendedCredentialKind.MDL, certNotAfter) }
    val boundaryPublishError = refusedWith { publisher.publish(ExtendedCredentialKind.MDL, "list-1") }
    check((boundaryRequireError as? ProtocolFailure)?.reason == FailureReason.SIGNER_UNAVAILABLE) {
        "expected SIGNER_UNAVAILABLE from requireAvailable at exact cert notAfter, got $boundaryRequireError"
    }
    check((boundaryPublishError as? ProtocolFailure)?.reason == FailureReason.SIGNER_UNAVAILABLE) {
        "expected SIGNER_UNAVAILABLE from publish at exact cert notAfter, got $boundaryPublishError"
    }

    // 1 second after certificate expiry (still inside the 60s cache window): cached token MUST NOT be returned.
    clock.now = certNotAfter.plusSeconds(1)
    val expiredError = refusedWith { publisher.publish(ExtendedCredentialKind.MDL, "list-1") }
    check((expiredError as? ProtocolFailure)?.reason == FailureReason.SIGNER_UNAVAILABLE) {
        "expected SIGNER_UNAVAILABLE 1s after cert expiry, got $expiredError"
    }
}

private fun testExtendedStatusHttpCacheControlClampedToSignerNotAfter() {
    val directory = Files.createTempDirectory("attest-extended-status-cache-clamp")
    try {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val certNotAfter = now.plusSeconds(10)
        val signerKey = generateEcP256()
        val shortCert = buildStatusTestCertificate(
            keyPair = signerKey,
            notBefore = now.minusSeconds(60),
            notAfter = certNotAfter,
            isCa = false,
            keyUsageBits = KeyUsage.digitalSignature,
        )
        val shortSigner = ExtendedStatusSigner(signerKey, listOf(shortCert.encoded))
        val records = FixtureAuthoritativeExtendedRecordProvider(SteppingClock(now))
        ExtendedHarness(directory, records, customStatusSigner = shortSigner, initialNow = now).use { h ->
            val response = h.client.exchange("GET", "/status/${h.runId}/extended/mdl/list-1")
            check(response.status == 200) { "expected 200, got ${response.status} ${String(response.body)}" }
            val cacheControl = response.headers["cache-control"].orEmpty()
            val maxAgeMatch = Regex("^public, max-age=([0-9]+)$").matchEntire(cacheControl)
            check(maxAgeMatch != null) { "expected public, max-age=<n>, got '$cacheControl'" }
            val maxAge = maxAgeMatch.groupValues[1].toLong()
            check(maxAge in 1L..10L) { "expected max-age <= 10 when cert has 10s left, got $maxAge ($cacheControl)" }

            // Advance to 9.5s (0.5s remaining < 1s): Cache-Control must become no-store.
            h.clock.now = now.plusMillis(9_500)
            val subSecondResp = h.client.exchange("GET", "/status/${h.runId}/extended/mdl/list-1")
            check(subSecondResp.status == 200) { "expected 200 with 0.5s left, got ${subSecondResp.status}" }
            val subSecondCc = subSecondResp.headers["cache-control"].orEmpty()
            check(subSecondCc == "no-store") { "expected Cache-Control: no-store when <1s left, got '$subSecondCc'" }

            // At exact notAfter: status list endpoint must refuse with 503 signer_unavailable.
            h.clock.now = certNotAfter
            val atBoundary = h.client.exchange("GET", "/status/${h.runId}/extended/mdl/list-1")
            check(atBoundary.status == 503) { "expected 503 at exact cert notAfter, got ${atBoundary.status}" }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testConcurrentAttestationStateStoresPreserveBothNonces() {
    val directory = Files.createTempDirectory("attest-state-store-concurrent")
    try {
        val now = Instant.parse("2026-06-01T10:00:00Z")
        val clock = SteppingClock(now)
        val path = directory.resolve("shared-state.jcs")
        val first = AttestationStateStore(path, clock)
        val second = AttestationStateStore(path, clock)

        val nonceA = NonceState("nonce-from-instance-1", now, now.plusSeconds(300), purpose = NoncePurpose.EXTENDED)
        val nonceB = NonceState("nonce-from-instance-2", now, now.plusSeconds(300), purpose = NoncePurpose.EXTENDED)
        first.createNonce(nonceA)
        second.createNonce(nonceB)

        // Both running instances and a freshly opened third instance observe both nonces.
        val third = AttestationStateStore(path, clock)
        for (store in listOf(first, second, third)) {
            check(store.nonce(nonceA.value)?.value == nonceA.value) { "missing nonceA" }
            check(store.nonce(nonceB.value)?.value == nonceB.value) { "missing nonceB" }
            check(store.outstandingNonceCount(now) == 2) { "expected 2 outstanding nonces, got ${store.outstandingNonceCount(now)}" }
        }

        // Consuming nonceA via instance 2 is immediately visible to instance 1 and blocks replay.
        second.consumeExtendedIssuance(
            tokenJti = "tok-shared-1",
            tokenExpiresAt = now.plusSeconds(120),
            dpopJkt = "jkt-shared-1",
            dpopJti = "dpop-shared-1",
            dpopExpiresAt = now.plusSeconds(120),
            nonceValue = nonceA.value,
            proofAndStatusDeadline = now.plusSeconds(120),
        )
        check((refusedWith {
            first.requireConsumableNonce(nonceA.value, now, NoncePurpose.EXTENDED)
        } as? ProtocolFailure)?.reason == FailureReason.INVALID_NONCE)
        check((refusedWith {
            first.requireUnreservedDpop("jkt-shared-1", "dpop-shared-1", now)
        } as? ProtocolFailure)?.reason == FailureReason.REPLAY)
        check((refusedWith {
            first.requireUnusedExtendedToken("tok-shared-1", now)
        } as? ProtocolFailure)?.reason == FailureReason.REPLAY)
        check(third.nonce(nonceB.value)?.requestDigest == null)
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testLegacyV1ReusedSlotDelayedRevocationDoesNotInvalidateReplacement() {
    val directory = Files.createTempDirectory("attest-extended-status-legacy-v1-reuse")
    try {
        val path = directory.resolve("legacy-v1-extended-status.jcs")
        val runId = "run-v1"
        val base = "https://attest.example.bg"
        val now = Instant.parse("2026-06-01T12:00:00Z")
        val clock = SteppingClock(now)
        val originalValidUntil = Instant.parse("2026-06-01T11:00:00Z")
        val replacementValidUntil = Instant.parse("2026-06-02T11:00:00Z")
        val clampedLiveMdlExpiry = Instant.parse("2026-06-01T23:59:59Z")
        val clampedLiveEhicExpiry = Instant.parse("2026-06-02T00:00:00Z")
        // Legacy v1 state file (no `sealed_through`):
        // - mdl list-1 index 0 expired at T1 and was reused by T2;
        // - mdl list-1 index 1 and ehic list-1 index 2 were issued pre-upgrade with clamped signed expiries < persisted valid_until.
        val legacyV1 = JSON.createObjectNode().apply {
            set("entries", JSON.createArrayNode()
                .add(JSON.createObjectNode()
                    .put("index", 0)
                    .put("list_id", "list-1")
                    .put("revoked", false)
                    .put("status_type", "mdl")
                    .put("valid_until", replacementValidUntil.epochSecond))
                .add(JSON.createObjectNode()
                    .put("index", 1)
                    .put("list_id", "list-1")
                    .put("revoked", false)
                    .put("status_type", "mdl")
                    .put("valid_until", replacementValidUntil.epochSecond))
                .add(JSON.createObjectNode()
                    .put("index", 2)
                    .put("list_id", "list-1")
                    .put("revoked", false)
                    .put("status_type", "ehic")
                    .put("valid_until", replacementValidUntil.epochSecond)))
            put("run_id", runId)
            put("status_base_uri", base)
            put("version", 1)
        }
        Files.write(path, Jcs.encode(legacyV1))

        fun open() = ExtendedCredentialStatusAllocator(
            runId = runId, shards = 2, statusBaseUri = base, entriesPerList = 8,
            persistence = FileExtendedStatusStore(path, runId, base),
            clock = clock,
        )
        val allocator = open()
        val mdlListUri = allocator.listUri("mdl", "list-1")
        val ehicListUri = allocator.listUri("ehic", "list-1")
        val originalRef = StatusReference(ordinal = 0, uri = mdlListUri, index = 0, validUntil = originalValidUntil)
        val replacementRef = StatusReference(ordinal = 0, uri = mdlListUri, index = 0, validUntil = replacementValidUntil)

        // Delayed revocation for the expired original credential (T1 <= now) must NOT invalidate the replacement (T2).
        check(!allocator.revoke(originalRef))
        check(!allocator.revoke(mdlListUri, 0, originalValidUntil))
        check(allocator.entry("mdl", "list-1", 0)?.revoked == false)
        check(allocator.packed("mdl", "list-1").first[0].toInt() and 1 == 0)

        // Post-upgrade allocation keeps exact version 2 format compatible with 850e04ae rolling-upgrade replicas.
        val postUpgrade = allocator.allocate("mdl", replacementValidUntil)
        check(postUpgrade.uri.endsWith("/list-3"))
        val persistedAfterUpgrade = JSON.readTree(Files.readAllBytes(path)) as ObjectNode
        check(persistedAfterUpgrade["version"].asInt() == 2) {
            "extended status store must write version 2 for rolling-upgrade compatibility, got ${persistedAfterUpgrade["version"]}"
        }
        check(persistedAfterUpgrade.propertyNames().toSet() == setOf("entries", "run_id", "sealed_through", "status_base_uri", "version"))
        val expectedEntryFields = setOf("index", "list_id", "revoked", "status_type", "valid_until")
        persistedAfterUpgrade["entries"].forEach { row ->
            check((row as ObjectNode).propertyNames().toSet() == expectedEntryFields) {
                "entry has unexpected fields for 850e04ae compatibility: ${row.propertyNames()}"
            }
        }
        val upgraded = open()

        // Pre-upgrade live mDL and EHIC credentials whose signed expiry was clamped earlier than persisted valid_until CAN be revoked.
        check(!upgraded.revoke(mdlListUri, 1, replacementValidUntil.plusSeconds(1)))
        check(upgraded.revoke(mdlListUri, 1, clampedLiveMdlExpiry))
        check(upgraded.entry("mdl", "list-1", 1)?.revoked == true)
        check(upgraded.revoke(ehicListUri, 2, clampedLiveEhicExpiry))
        check(upgraded.entry("ehic", "list-1", 2)?.revoked == true)

        // Delayed revocation for the expired original credential (T1) STILL fails closed after upgrade.
        check(!upgraded.revoke(originalRef))

        // Post-upgrade non-recycled v2 entry refuses expiry beyond persisted validUntil and accepts <= validUntil.
        check(!upgraded.revoke(postUpgrade.uri, postUpgrade.index, postUpgrade.validUntil.plusSeconds(1)))
        check(upgraded.revoke(postUpgrade))

        // Revoking the replacement credential (T2) succeeds and flips bit 0 to 1.
        check(upgraded.revoke(replacementRef))
        check(upgraded.entry("mdl", "list-1", 0)?.revoked == true)
        check(upgraded.packed("mdl", "list-1").first[0].toInt() and 1 == 1)

        val reloaded = open()
        check(reloaded.entry("mdl", "list-1", 0)?.revoked == true)
        check(reloaded.entry("mdl", "list-1", 1)?.revoked == true)
        check(reloaded.entry("ehic", "list-1", 2)?.revoked == true)
        check(!reloaded.revoke(originalRef))

        // Pre-upgrade v2 file on a non-recycled list (generation > sealed_through) also revokes by clamped signed expiry.
        val v2Path = directory.resolve("legacy-v2-extended-status.jcs")
        val legacyV2 = JSON.createObjectNode().apply {
            set("entries", JSON.createArrayNode().add(
                JSON.createObjectNode()
                    .put("index", 3)
                    .put("list_id", "list-3")
                    .put("revoked", false)
                    .put("status_type", "ehic")
                    .put("valid_until", replacementValidUntil.epochSecond),
            ))
            put("run_id", runId)
            put("sealed_through", 2)
            put("status_base_uri", base)
            put("version", 2)
        }
        Files.write(v2Path, Jcs.encode(legacyV2))
        val v2Allocator = ExtendedCredentialStatusAllocator(
            runId = runId, shards = 2, statusBaseUri = base, entriesPerList = 8,
            persistence = FileExtendedStatusStore(v2Path, runId, base),
            clock = clock,
        )
        val v2Uri = v2Allocator.listUri("ehic", "list-3")
        check(!v2Allocator.revoke(v2Uri, 3, replacementValidUntil.plusSeconds(1)))
        check(v2Allocator.revoke(v2Uri, 3, originalValidUntil))
        check(v2Allocator.entry("ehic", "list-3", 3)?.revoked == true)

        // Existing version 3 files on disk are still accepted on read and rewritten cleanly as version 2.
        val v3Path = directory.resolve("legacy-v3-extended-status.jcs")
        val legacyV3 = JSON.createObjectNode().apply {
            set("entries", JSON.createArrayNode().add(
                JSON.createObjectNode()
                    .put("exact_valid_until", false)
                    .put("index", 4)
                    .put("list_id", "list-3")
                    .put("revoked", false)
                    .put("status_type", "mdl")
                    .put("valid_until", replacementValidUntil.epochSecond),
            ))
            put("run_id", runId)
            put("sealed_through", 2)
            put("status_base_uri", base)
            put("version", 3)
        }
        Files.write(v3Path, Jcs.encode(legacyV3))
        val v3Allocator = ExtendedCredentialStatusAllocator(
            runId = runId, shards = 2, statusBaseUri = base, entriesPerList = 8,
            persistence = FileExtendedStatusStore(v3Path, runId, base),
            clock = clock,
        )
        check(v3Allocator.revoke(v3Allocator.listUri("mdl", "list-3"), 4, replacementValidUntil))
        val rewritten = JSON.readTree(Files.readAllBytes(v3Path)) as ObjectNode
        check(rewritten["version"].asInt() == 2)
        check((rewritten["entries"][0] as ObjectNode).propertyNames().toSet() == expectedEntryFields)
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

/** A real HTTP/2 attestation application plus a wallet that requests credentials with pid-provider-minted tokens. */
private class ExtendedHarness(
    val directory: Path,
    recordProvider: AuthoritativeExtendedRecordProvider,
    withEhicSigner: Boolean = true,
    statusSigner: Boolean = false,
    statePath: Path = directory.resolve("state.jcs"),
    shared: ExtendedHarness? = null,
    extendedAuthority: String? = null,
    private val liveStatusDeadline: (UpstreamStatusRole, Instant) -> Instant? = { _, _ -> null },
    customStatusSigner: ExtendedStatusSigner? = null,
    initialNow: Instant? = null,
) : AutoCloseable {
    val now: Instant = initialNow ?: shared?.now ?: Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = SteppingClock(now)
    val runId: String = shared?.runId ?: B64.encodeToString(ByteArray(16) { (it + 71).toByte() })
    private val poa: DocumentSignerMaterial = shared?.poa ?: buildAppDocumentSignerMaterial(now, runId).first
    private val tls: Pair<TlsServerMaterial, X509Certificate> = shared?.tls ?: buildAppTlsMaterial(now)
    val mdlPki: IssuerCertPair = shared?.mdlPki ?: buildIssuerCertPair("E2E-mDL", now, ekuOid = MDL_DS_EKU_OID)
    val ehicPki: IssuerCertPair = shared?.ehicPki ?: buildIssuerCertPair("E2E-EHIC", now)
    val statusPki: IssuerCertPair = shared?.statusPki ?: buildIssuerCertPair("E2E-Status", now)
    private val kaPki: IssuerCertPair = shared?.kaPki ?: buildIssuerCertPair("E2E-KA", now)
    val pidTokenKey: KeyPair = shared?.pidTokenKey ?: generateEcP256()
    private val kaStatusExpiry = poa.teardown.plusSeconds(31L * 86_400)
    private val random = SecureRandom()

    val app: AttestationApplication = AttestationApplication.start(
        AttestationConfiguration(
            runId = runId,
            clock = clock,
            teardown = poa.teardown,
            grantSigner = generateEcP256().public,
            accessTokenSigner = pidTokenKey.public,
            walletAuthority = kaPki.rootCert.publicKey,
            statusEvidenceKey = generateEcP256().public,
            pidTerminalizationKey = generateEcP256().public,
            walletTerminalizationKey = generateEcP256().public,
            documentSigner = poa,
            statePath = statePath,
            extendedAuthority = extendedAuthority,
            admittedKaSignerSpkiSha256 = setOf(sha256Hex(kaPki.leafCert.publicKey.encoded)),
            statusLifecycle = fixtureExtendedWiaStatus(runId, kaStatusExpiry),
            upstreamStatusResolver = UpstreamStatusResolver { role, _, _, at -> liveStatusDeadline(role, at) ?: kaStatusExpiry },
            issuerNonceTokens = IssuerNonceTokens(generateEcP256()),
            minimumKeyAssurance = AttestationKeyAssurance.MODERATE,
            mdlSigner = ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.MDL, mdlPki.leafKey, mdlPki.leafCert.encoded,
                mdlPki.rootCert.encoded, mdlPki.crl.encoded, poa.teardown),
            ehicSigner = if (withEhicSigner) {
                ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.EHIC, ehicPki.leafKey, ehicPki.leafCert.encoded,
                    ehicPki.rootCert.encoded, ehicPki.crl.encoded, poa.teardown)
            } else {
                null
            },
            extendedRecordProvider = recordProvider,
            extendedStatusSigner = customStatusSigner ?: if (statusSigner) ExtendedStatusSigner(statusPki.leafKey, listOf(statusPki.leafCert.encoded)) else null,
        ),
        tls.first,
    )
    val client = SimpleH2Client(app.localPort, tls.second)
    fun client(authority: String, sniHost: String = authority.substringBefore(':')) =
        SimpleH2Client(app.localPort, tls.second, authority, sniHost)

    val dpopKey: KeyPair = generateEcP256()
    val dpopJkt: String = PublicJwk.fromKey(dpopKey.public).thumbprint()

    override fun close() = app.close()

    fun endpoint(kind: ExtendedCredentialKind) = "${CanonicalAttestationProfile.issuer}/openid4vci/$runId/${kind.pathSegment}"

    /** pid-provider's real authorization server for this run, signing extended tokens with the key SVC-ATTEST admits. */
    private val pidAuthorizationServer = PidExtendedAuthorizationServer(runId, clock, poa.teardown, pidTokenKey)
    private var pidIssuanceSequence = 0

    /**
     * Obtains the DPoP-bound mDL / EHIC access token from pid-provider's PAR -> authorize -> token flow (minted by
     * `PidIssuanceService.issueExtendedToken`); [issuanceLabel] only names the pid-provider issuance transaction.
     */
    fun pidMintedAccessToken(scope: String, issuanceLabel: String): String {
        val extendedScope = checkNotNull(bg.openwallet.pidprovider.ExtendedCredentialScope.fromWire(scope))
        val token = pidAuthorizationServer.obtain(extendedScope, "$issuanceLabel-${++pidIssuanceSequence}", dpopKey).accessToken
        val payload = JSON.readTree(decodeBase64Url(token.split('.')[1]))
        check(payload.propertyNames().toSet() == bg.openwallet.pidprovider.EXTENDED_ACCESS_TOKEN_CLAIMS &&
            payload["scope"].asString() == scope && payload["cnf"]["jkt"].asString() == dpopJkt && payload["run_id"].asString() == runId &&
            payload["sub"].asString().startsWith("SYN-")) { "pid-provider extended token claims: $payload" }
        return token
    }

    data class Dpop(val compact: String, val jti: String)

    fun dpop(kind: ExtendedCredentialKind, accessToken: String): Dpop {
        val jti = B64.encodeToString(ByteArray(16).also(random::nextBytes))
        val compact = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").set("jwk", PublicJwk.fromKey(dpopKey.public).node()).put("typ", "dpop+jwt"),
            JSON.createObjectNode().put("ath", sha256B64(accessToken)).put("htm", "POST").put("htu", endpoint(kind))
                .put("iat", now.epochSecond).put("jti", jti),
            dpopKey,
        )
        return Dpop(compact, jti)
    }

    fun nonce(): String = app.service.extendedNonce(app.extendedIssuerIdentifier, null)

    fun proofBody(kind: ExtendedCredentialKind, holder: KeyPair, nonce: String, proofTime: Instant = now): ByteArray {
        val holderJwk = PublicJwk.fromKey(holder.public)
        val kaStatusUri = CanonicalAttestationProfile.kaStatusUriTemplate.replace("{run_id}", runId).replace("{list_id}", "list-1")
        val ka = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.kaType)
                .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(kaPki.leafCert.encoded))),
            JSON.createObjectNode()
                .set("attested_keys", JSON.createArrayNode().add(holderJwk.node()))
                .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                .put("exp", now.plusSeconds(600).epochSecond)
                .put("iat", now.epochSecond)
                .set("key_storage", JSON.createArrayNode().add("iso_18045_moderate"))
                .set("key_storage_status", JSON.createObjectNode().put("exp", kaStatusExpiry.epochSecond).set("status",
                    JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 11).put("uri", kaStatusUri))))
                .put("nonce", nonce)
                .set("user_authentication", JSON.createArrayNode().add("iso_18045_moderate")),
            kaPki.leafKey,
        )
        val proof = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").set("jwk", holderJwk.node()).put("key_attestation", ka)
                .put("typ", CanonicalAttestationProfile.proofType),
            JSON.createObjectNode().put("aud", app.extendedIssuerIdentifier).put("iat", proofTime.epochSecond).put("nonce", nonce),
            holder,
        )
        return Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", kind.configurationId)
            .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof))))
    }

    fun request(
        kind: ExtendedCredentialKind, accessToken: String, dpop: Dpop, body: ByteArray,
        http: SimpleH2Client = client,
    ): SimpleH2Response = http.exchange(
        method = "POST",
        path = "/openid4vci/$runId/${kind.pathSegment}",
        body = body,
        extraHeaders = listOf(
            "content-type" to "application/json",
            "content-length" to body.size.toString(),
            "authorization" to "DPoP $accessToken",
            "dpop" to dpop.compact,
        ),
    )

    fun statusPath(uri: String): String = "/" + uri.substringAfter("://").substringAfter('/')
}

private fun testStatusReservationFailureLeavesProofUsable() {
    val directory = Files.createTempDirectory("attest-extended-status-reservation")
    val today = LocalDate.now(ZoneOffset.UTC)
    val record = MdlSourceRecord("ПЕТРОВ", "ИВАН", LocalDate.of(1988, 4, 21), today.minusYears(1), today.plusYears(5),
        documentNumber = "285001122", drivingPrivileges = listOf(DrivingPrivilegeRecord("B", today.minusYears(1), today.plusYears(5))),
        portrait = SAMPLE_PORTRAIT)
    val records = object : AuthoritativeExtendedRecordProvider {
        override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord = record
        override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? = error("not requested")
    }
    try {
        ExtendedHarness(directory, records, withEhicSigner = false).use { h ->
            val token = h.pidMintedAccessToken(MDL_DOC_TYPE, "bg-citizen-1")
            val dpop = h.dpop(ExtendedCredentialKind.MDL, token)
            val poa = h.app.service.nonce(BgowPad.encode(ByteArray(0), CanonicalAttestationProfile.nonceRequestBytes, SecureRandom()))
            val poaNonce = JSON.readTree(BgowPad.decode(poa, CanonicalAttestationProfile.nonceResponseBytes))["c_nonce"].asString()
            val wrongPurpose = h.request(ExtendedCredentialKind.MDL, token, dpop,
                h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), poaNonce))
            check(wrongPurpose.status == 400 && JSON.readTree(wrongPurpose.body)["error"].asString() == "invalid_nonce")
            check(h.app.service.nonceState(poaNonce)?.requestDigest == null)
            val nonce = h.nonce()
            val body = h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), nonce)
            // A non-empty directory where the status file belongs makes its atomic replacement fail.
            val blocker = directory.resolve("state.jcs.extended-status")
            Files.createDirectory(blocker)
            Files.createFile(blocker.resolve("occupied"))
            val failed = runCatching { h.request(ExtendedCredentialKind.MDL, token, dpop, body) }
            check(failed.getOrNull()?.status != 200) { "issuance succeeded without a durable status entry" }
            check(h.app.service.nonceState(nonce)?.requestDigest == null && !h.app.service.dpopReserved(h.dpopJkt, dpop.jti)) {
                "a failed status reservation consumed the c_nonce or DPoP jti"
            }
            Files.delete(blocker.resolve("occupied"))
            Files.delete(blocker)
            // The very same proof is still good for exactly one issuance.
            val issued = h.request(ExtendedCredentialKind.MDL, token, dpop, body)
            check(issued.status == 200) { "retry after recovery: ${issued.status} ${String(issued.body)}" }
            check(h.request(ExtendedCredentialKind.MDL, token, dpop, body).status == 401)
        }
        // Handing a never-disclosed reservation back frees it durably; unknown references are ignored.
        val persistence = InMemoryExtendedStatusPersistence()
        val allocator = ExtendedCredentialStatusAllocator("run", persistence = persistence)
        val reference = allocator.allocate("mdl", Instant.now().plusSeconds(600))
        check(allocator.allocatedCount() == 1 && persistence.load().entries.size == 1)
        allocator.release(reference)
        allocator.release(reference)
        check(allocator.allocatedCount() == 0 && persistence.load().entries.isEmpty())
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testExtendedPreconditionsLeaveNonceAndDpopUnconsumed() {
    val directory = Files.createTempDirectory("attest-extended-preconditions")
    val today = LocalDate.now(ZoneOffset.UTC)
    val record = MdlSourceRecord("ПЕТРОВ", "ИВАН", LocalDate.of(1988, 4, 21), today.minusYears(1), today.plusYears(5),
        documentNumber = "285001122", drivingPrivileges = listOf(DrivingPrivilegeRecord("B", today.minusYears(1), today.plusYears(5))),
        portrait = SAMPLE_PORTRAIT)
    var mode = "unavailable"
    val switchable = object : AuthoritativeExtendedRecordProvider {
        override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? = when (mode) {
            "unavailable" -> throw ExtendedRecordSourceUnavailable("registry down")
            "missing" -> null
            "expired-at-issuance" -> record.copy(expiryDate = today.minusDays(1))
            else -> record
        }

        override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? = error("EHIC signer is absent")
    }
    try {
        ExtendedHarness(directory, switchable, withEhicSigner = false).use { h ->
            val holder = generateEcP256()
            val token = h.pidMintedAccessToken(MDL_DOC_TYPE, "bg-citizen-1")
            val nonce = h.nonce()
            val dpop = h.dpop(ExtendedCredentialKind.MDL, token)
            val body = h.proofBody(ExtendedCredentialKind.MDL, holder, nonce)
            fun unconsumed() = h.app.service.nonceState(nonce)?.requestDigest == null && !h.app.service.dpopReserved(h.dpopJkt, dpop.jti)

            // 1. Authoritative source unavailable -> 503, nonce and DPoP jti untouched.
            val unavailable = h.request(ExtendedCredentialKind.MDL, token, dpop, body)
            check(unavailable.status == 503 && JSON.readTree(unavailable.body)["error"].asString() == "record_source_unavailable") {
                "unavailable source: ${unavailable.status} ${String(unavailable.body)}"
            }
            check(unconsumed()) { "a failed record-source precondition must not consume the c_nonce or DPoP jti" }

            // 2. No authoritative record for the subject -> 403, still untouched.
            mode = "missing"
            val missing = h.request(ExtendedCredentialKind.MDL, token, dpop, body)
            check(missing.status == 403 && JSON.readTree(missing.body)["error"].asString() == "credential_record_not_found")
            check(unconsumed())

            // 3. Signer unavailable (no EHIC signer configured) -> 503 before anything is consumed.
            val ehicToken = h.pidMintedAccessToken(EHIC_VCT, "bg-citizen-1")
            val ehicNonce = h.nonce()
            val ehicDpop = h.dpop(ExtendedCredentialKind.EHIC, ehicToken)
            val noSigner = h.request(ExtendedCredentialKind.EHIC, ehicToken, ehicDpop, h.proofBody(ExtendedCredentialKind.EHIC, generateEcP256(), ehicNonce))
            check(noSigner.status == 503 && JSON.readTree(noSigner.body)["error"].asString() == "signer_unavailable")
            check(h.app.service.nonceState(ehicNonce)?.requestDigest == null && !h.app.service.dpopReserved(h.dpopJkt, ehicDpop.jti))

            // 4. Once the dependency recovers, the very same nonce and DPoP proof succeed exactly once.
            mode = "available"
            val issued = h.request(ExtendedCredentialKind.MDL, token, dpop, body)
            check(issued.status == 200) { "retry after recovery: ${issued.status} ${String(issued.body)}" }
            check(h.app.service.nonceState(nonce)?.requestDigest != null && h.app.service.dpopReserved(h.dpopJkt, dpop.jti))
            check(h.request(ExtendedCredentialKind.MDL, token, dpop, body).status == 401)
            val freshNonce = h.nonce()
            val freshProof = h.dpop(ExtendedCredentialKind.MDL, token)
            val repeated = h.request(ExtendedCredentialKind.MDL, token, freshProof,
                h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), freshNonce))
            check(repeated.status == 401 && JSON.readTree(repeated.body)["error"].asString() == "replay")
            check(h.app.service.nonceState(freshNonce)?.requestDigest == null)
            check(!h.app.service.dpopReserved(h.dpopJkt, freshProof.jti))

            val statusFile = directory.resolve("state.jcs.extended-status")
            val before = Files.readAllBytes(statusFile)
            mode = "expired-at-issuance"
            val expiredToken = h.pidMintedAccessToken(MDL_DOC_TYPE, "expired-authoritative-record")
            val expiredNonce = h.nonce()
            val expiredProof = h.dpop(ExtendedCredentialKind.MDL, expiredToken)
            val failed = h.request(ExtendedCredentialKind.MDL, expiredToken, expiredProof,
                h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), expiredNonce))
            check(failed.status == 400 && JSON.readTree(failed.body)["error"].asString() == "expired")
            check(h.app.service.nonceState(expiredNonce)?.requestDigest != null)
            check(h.app.service.dpopReserved(h.dpopJkt, expiredProof.jti))
            check(Files.readAllBytes(statusFile).contentEquals(before)) { "an undisclosed status allocation was retained" }
        }
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testExtendedRedemptionDeadlines() {
    for (expiringStatus in listOf(null, UpstreamStatusRole.WIA, UpstreamStatusRole.KA)) {
        val directory = Files.createTempDirectory("attest-extended-deadlines")
        lateinit var clock: SteppingClock
        val source = object : AuthoritativeExtendedRecordProvider {
            override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord {
                clock.now = clock.now.plusSeconds(2)
                val today = LocalDate.ofInstant(clock.now, ZoneOffset.UTC)
                return MdlSourceRecord("ПЕТРОВ", "ИВАН", LocalDate.of(1988, 4, 21), today.minusYears(1), today.plusYears(5),
                    documentNumber = "285001122",
                    drivingPrivileges = listOf(DrivingPrivilegeRecord("B", today.minusYears(1), today.plusYears(5))),
                    portrait = SAMPLE_PORTRAIT)
            }
            override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? =
                error("Only mDL is used by this test")
        }
        try {
            ExtendedHarness(directory, source, liveStatusDeadline = { role, now ->
                if (role == expiringStatus) now.plusSeconds(1) else null
            }).use { h ->
                clock = h.clock
                val token = h.pidMintedAccessToken(MDL_DOC_TYPE, "expiring-deadline")
                val nonce = h.nonce()
                val dpop = h.dpop(ExtendedCredentialKind.MDL, token)
                val proofTime = if (expiringStatus == null) h.now.minusSeconds(59) else h.now
                val body = h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), nonce, proofTime)
                val response = h.request(ExtendedCredentialKind.MDL, token, dpop, body)
                check(response.status == 400 && JSON.readTree(response.body)["error"].asString() == "wrong_time") {
                    "deadline $expiringStatus: ${response.status} ${String(response.body)}"
                }
                check(clock.now == h.now.plusSeconds(2))
                check(h.app.service.nonceState(nonce)?.requestDigest == null)
                check(!h.app.service.dpopReserved(h.dpopJkt, dpop.jti))
                check(!Files.exists(directory.resolve("state.jcs.extended-status")))
                if (expiringStatus == UpstreamStatusRole.KA) {
                    clock.now = h.now
                    var released = false
                    val proof = MdlAndEhicIssuer.parseExtendedCredentialProofRequest(body, MDL_DOC_TYPE)
                    val failure = refusedWith {
                        h.app.service.authenticateExtendedCredentialRequest(
                            h.runId, h.endpoint(ExtendedCredentialKind.MDL), MDL_DOC_TYPE, token, dpop.compact,
                            proof, h.app.extendedIssuerIdentifier,
                            reserve = { _, _ -> clock.now = h.now.plusSeconds(2) },
                            release = { released = true },
                            precondition = {},
                        )
                    }
                    check(failure is ProtocolFailure && failure.reason == FailureReason.WRONG_TIME && released)
                    check(h.app.service.nonceState(nonce)?.requestDigest == null)
                    check(!h.app.service.dpopReserved(h.dpopJkt, dpop.jti))
                }
            }
        } finally {
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
        }
    }
}

private data class StatusListToken(val header: tools.jackson.databind.JsonNode, val payload: tools.jackson.databind.JsonNode, val bits: ByteArray)

/** Verifies a `statuslist+jwt` the way a relying party / validation service does and returns its decoded bits. */
private fun verifyStatusListToken(compact: String, expectedSigner: X509Certificate, expectedUri: String, now: Instant): StatusListToken {
    val parts = compact.split('.')
    check(parts.size == 3)
    val header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]))
    val payload = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]))
    check(header.propertyNames().toSet() == setOf("alg", "kid", "typ", "x5c") && header["alg"].asString() == "ES256" &&
        header["typ"].asString() == "statuslist+jwt")
    val leaf = CertificateFactory.getInstance("X.509")
        .generateCertificate(Base64.getDecoder().decode(header["x5c"][0].asString()).inputStream()) as X509Certificate
    check(leaf.encoded.contentEquals(expectedSigner.encoded)) { "status list x5c leaf must be the expected signer" }
    check(Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(leaf.publicKey)
        update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        verify(Base64.getUrlDecoder().decode(parts[2]))
    }) { "status list signature must verify" }
    check(payload.propertyNames().toSet() == setOf("exp", "iat", "iss", "profile_id", "run_id", "status_list", "sub", "ttl"))
    check(payload["sub"].asString() == expectedUri && payload["iat"].asLong() <= now.epochSecond && payload["exp"].asLong() > now.epochSecond)
    check(payload["ttl"].asLong() in 1..CanonicalAttestationProfile.statusTtlSeconds && payload["status_list"]["bits"].asInt() == 1)
    val inflater = Inflater()
    val bits = try {
        inflater.setInput(Base64.getUrlDecoder().decode(payload["status_list"]["lst"].asString()))
        val out = ByteArray(CanonicalAttestationProfile.statusEntriesPerList / 8)
        check(inflater.inflate(out) == out.size && inflater.finished())
        out
    } finally {
        inflater.end()
    }
    return StatusListToken(header, payload, bits)
}

private fun StatusListToken.bit(index: Int): Int = (bits[index / 8].toInt() shr (index % 8)) and 1

/** One mDL issued over HTTP/2: its status reference, holder device key and exact IssuerSigned bytes. */
private class IssuedMdl(val uri: String, val index: Int, val holder: KeyPair, val issuerSigned: ByteArray)

private fun testExtendedDefaultPortAuthority() {
    val directory = Files.createTempDirectory("attest-extended-default-port")
    try {
        val records = extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FIXTURE"), Clock.systemUTC())
        val authority = "attest.bg-open-wallet.test"
        ExtendedHarness(directory, records, extendedAuthority = "$authority:443").use { h ->
            val issuer = "https://$authority"
            check(h.app.extendedIssuerIdentifier == issuer)
            for ((kind, host) in listOf(
                ExtendedCredentialKind.MDL to authority,
                ExtendedCredentialKind.EHIC to "$authority:443",
            )) {
                val client = h.client(host)
                val response = client.exchange("GET", "/openid4vci/${h.runId}/extended-credential-configurations")
                check(response.status == 200)
                check(JSON.readTree(response.body)["credential_issuer"].asString() == issuer)
                val challenge = client.exchange("POST", "/openid4vci/${h.runId}/extended/nonce")
                check(challenge.status == 200)
                val nonce = JSON.readTree(challenge.body)["c_nonce"].asString()
                val token = h.pidMintedAccessToken(kind.configurationId, "default-port")
                val dpop = h.dpop(kind, token)
                val credential = h.request(kind, token, dpop, h.proofBody(kind, generateEcP256(), nonce), client)
                check(credential.status == 200) { "Default-port ${kind.configurationId}: ${credential.status} ${String(credential.body)}" }
            }
        }
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testMalformedExtendedAuthorityRejected() {
    val directory = Files.createTempDirectory("attest-extended-malformed-authority")
    try {
        val records = extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FIXTURE"), Clock.systemUTC())
        val configuredAuthority = "attest.bg-open-wallet.test:8443"
        ExtendedHarness(directory, records, extendedAuthority = configuredAuthority).use { h ->
            val validClient = h.client(configuredAuthority)
            check(validClient.exchange("GET", "/openid4vci/${h.runId}/extended-credential-configurations").status == 200)
            check(validClient.exchange("GET", "/status/${h.runId}/extended/mdl/list-1").status == 200)

            for (malformed in listOf(
                "$configuredAuthority:443",
                "attest.bg-open-wallet.test:0443",
                "attest.bg-open-wallet.test:",
                "attest.bg-open-wallet.test:2147483648",
                "user@$configuredAuthority",
            )) {
                val badClient = h.client(malformed, sniHost = "attest.bg-open-wallet.test")
                check(badClient.exchange("GET", "/openid4vci/${h.runId}/extended-credential-configurations").status == 400) {
                    "discovery must reject malformed authority $malformed"
                }
                check(badClient.exchange("POST", "/openid4vci/${h.runId}/extended/nonce").status == 400) {
                    "nonce must reject malformed authority $malformed"
                }
                check(badClient.exchange("GET", "/status/${h.runId}/extended/mdl/list-1").status == 404) {
                    "status list must reject malformed authority $malformed"
                }
                val nonceResp = validClient.exchange("POST", "/openid4vci/${h.runId}/extended/nonce")
                check(nonceResp.status == 200)
                val nonce = JSON.readTree(nonceResp.body)["c_nonce"].asString()
                val token = h.pidMintedAccessToken(MDL_DOC_TYPE, "malformed-authority")
                val dpop = h.dpop(ExtendedCredentialKind.MDL, token)
                val body = h.proofBody(ExtendedCredentialKind.MDL, generateEcP256(), nonce)
                val issueResp = h.request(ExtendedCredentialKind.MDL, token, dpop, body, badClient)
                check(issueResp.status == 400 && JSON.readTree(issueResp.body)["error"].asString() == "wrong_header") {
                    "issuance must reject malformed authority $malformed, got ${issueResp.status} ${String(issueResp.body)}"
                }
            }
        }
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun testExtendedIssuanceStatusPublicationEndToEnd() {
    val directory = Files.createTempDirectory("attest-extended-e2e")
    val random = SecureRandom()
    fun presentationNonce() = B64.encodeToString(ByteArray(16).also(random::nextBytes))
    try {
        val provider = extendedRecordProviderFromEnvironment(mapOf("BGOW_ATTEST_EXTENDED_RECORD_MODE" to "FIXTURE"), Clock.systemUTC())
        val h = ExtendedHarness(directory, provider)
        val revoked: Pair<String, Int>
        val revokedMdlPresentation: Pair<ByteArray, String>
        try {
            // 1. mDL: pid-provider PAR/authorize/token (mDL scope) -> POST /mdl-credential -> verified ISO 18013-5 IssuerSigned.
            val mdlHolder = generateEcP256()
            val mdlToken = h.pidMintedAccessToken(MDL_DOC_TYPE, "bg-citizen-e2e")
            val mdlResponse = h.request(ExtendedCredentialKind.MDL, mdlToken, h.dpop(ExtendedCredentialKind.MDL, mdlToken),
                h.proofBody(ExtendedCredentialKind.MDL, mdlHolder, h.nonce()))
            check(mdlResponse.status == 200) { "mDL issuance: ${mdlResponse.status} ${String(mdlResponse.body)}" }
            val mdlJson = JSON.readTree(mdlResponse.body)
            check(mdlJson.propertyNames().toSet() == setOf("credential", "doctype", "format", "status") && mdlJson["format"].asString() == "mso_mdoc")
            val mdlIssuerSigned = decodeBase64Url(mdlJson["credential"].asString())
            val mdl = MdlAndEhicIssuer.verifyMdlMdoc(ExactBytes(mdlIssuerSigned), h.mdlPki.rootCert, h.now)
            check(mdl.docType == MDL_DOC_TYPE && mdl.holderDeviceKey == PublicJwk.fromKey(mdlHolder.public) && mdl.claims["family_name"] == "SYNTHETIC")
            check(mdl.statusUri == mdlJson["status"]["uri"].asString() && mdl.statusIndex == mdlJson["status"]["idx"].asInt())
            check(mdl.statusUri.startsWith("https://attest.bg-open-wallet.test/status/${h.runId}/extended/mdl/list-"))

            // 2. EHIC: pid-provider PAR/authorize/token (EHIC scope) -> POST /ehic-credential -> verified SD-JWT VC.
            val ehicHolder = generateEcP256()
            val ehicToken = h.pidMintedAccessToken(EHIC_VCT, "bg-citizen-e2e")
            val ehicResponse = h.request(ExtendedCredentialKind.EHIC, ehicToken, h.dpop(ExtendedCredentialKind.EHIC, ehicToken),
                h.proofBody(ExtendedCredentialKind.EHIC, ehicHolder, h.nonce()))
            check(ehicResponse.status == 200) { "EHIC issuance: ${ehicResponse.status} ${String(ehicResponse.body)}" }
            val ehicJson = JSON.readTree(ehicResponse.body)
            val ehicCredential = ehicJson["credential"].asString()
            val ehic = MdlAndEhicIssuer.verifyEhicSdJwt(ehicCredential, h.ehicPki.rootCert, h.now)
            check(ehic.vct == EHIC_VCT && ehic.issuer == "https://attest.bg-open-wallet.test" && ehic.holderDeviceKey == PublicJwk.fromKey(ehicHolder.public))
            check(ehic.statusUri == ehicJson["status"]["uri"].asString() && ehic.statusIndex == ehicJson["status"]["idx"].asInt())
            check(ehic.statusUri.startsWith("https://attest.bg-open-wallet.test/status/${h.runId}/extended/ehic/list-"))

            // 3. GET /status/{runId}/extended/{type}/{listId} over HTTP/2: signed statuslist+jwt, entry VALID (0).
            fun fetchRaw(uri: String): ByteArray {
                val response = h.client.exchange("GET", h.statusPath(uri))
                check(response.status == 200 && response.headers["content-type"] == "application/statuslist+jwt") {
                    "status list fetch: ${response.status} ${String(response.body)}"
                }
                return response.body
            }
            fun fetch(uri: String, signer: X509Certificate): StatusListToken =
                verifyStatusListToken(String(fetchRaw(uri), Charsets.US_ASCII), signer, uri, h.now)
            val mdlList = fetch(mdl.statusUri, h.mdlPki.leafCert)
            check(mdlList.bit(mdl.statusIndex) == 0 && mdlList.payload["iss"].asString() == "https://attest.bg-open-wallet.test")
            check(mdlList.payload["run_id"].asString() == h.runId && mdlList.header["kid"].asString().isNotBlank())
            check(fetch(ehic.statusUri, h.ehicPki.leafCert).bit(ehic.statusIndex) == 0)

            // 4. Wallet presentations validated by validation-service with pinned trust built from this deployment's
            //    IACA / EHIC root / status roots: DeviceResponse with OpenID4VP DeviceAuth, SD-JWT VC with KB-JWT.
            val validation = extendedValidationService(h.app.extendedIssuerIdentifier, h.runId, h.mdlPki.rootCert,
                h.ehicPki.rootCert, h.ehicPki.leafCert, mdlStatusRoot = h.mdlPki.rootCert, ehicStatusRoot = h.ehicPki.rootCert)
            val mdlNonce = presentationNonce()
            val mdlPresentation = walletMdlDeviceResponse(mdlIssuerSigned, mdlHolder, mdlNonce)
            val ehicNonce = presentationNonce()
            val ehicPresentation = walletEhicPresentation(ehicCredential, ehicHolder, ehicNonce, h.now)
            fun validateMdl(statusList: ByteArray, nonce: String = mdlNonce) =
                validation.validate(mdlValidationRequest(mdlPresentation, statusList, nonce, h.mdlPki.crl.encoded, h.now))
            fun validateEhic(statusList: ByteArray) =
                validation.validate(ehicValidationRequest(ehicPresentation, statusList, ehicNonce, h.now))
            validateMdl(fetchRaw(mdl.statusUri)).requireValid("mDL DeviceResponse")
            validateEhic(fetchRaw(ehic.statusUri)).requireValid("EHIC presentation")
            // The validation is real: a presentation bound to another verifier nonce, or the other type's list, fails.
            check(validateMdl(fetchRaw(mdl.statusUri), nonce = presentationNonce()).result == ValidationOutcome.INVALID)
            check(validateEhic(fetchRaw(mdl.statusUri)).result == ValidationOutcome.INVALID)

            // 5. Revoke -> the published bit flips to INVALID (1) and validation reports REVOKED; others are unaffected.
            check(!h.app.revokeExtendedStatus(mdl.statusUri, mdl.statusIndex, mdl.validUntil.plusSeconds(1)))
            check(h.app.revokeExtendedStatus(mdl.statusUri, mdl.statusIndex, mdl.validUntil))
            check(!h.app.revokeExtendedStatus(mdl.statusUri.replace("/mdl/", "/pid/"), mdl.statusIndex, mdl.validUntil))
            check(fetch(mdl.statusUri, h.mdlPki.leafCert).bit(mdl.statusIndex) == 1)
            check(fetch(ehic.statusUri, h.ehicPki.leafCert).bit(ehic.statusIndex) == 0)
            validateMdl(fetchRaw(mdl.statusUri)).requireRevoked("revoked mDL")
            validateEhic(fetchRaw(ehic.statusUri)).requireValid("EHIC after mDL revocation")
            check(!h.app.revokeExtendedStatus(ehic.statusUri, ehic.statusIndex, ehic.expiresAt.plusSeconds(1)))
            check(h.app.revokeExtendedStatus(ehic.statusUri, ehic.statusIndex, ehic.expiresAt))
            check(fetch(ehic.statusUri, h.ehicPki.leafCert).bit(ehic.statusIndex) == 1)
            validateEhic(fetchRaw(ehic.statusUri)).requireRevoked("revoked EHIC")

            // 6. Unknown run / type / list and non-GET or wrong-authority requests are refused.
            val listId = mdl.statusUri.substringAfterLast('/')
            check(h.client.exchange("GET", "/status/other-run/extended/mdl/$listId").status == 404)
            check(h.client.exchange("GET", "/status/${h.runId}/extended/pid/$listId").status == 404)
            check(h.client.exchange("GET", "/status/${h.runId}/extended/mdl/list-17").status == 404)
            check(h.client.exchange("GET", "/status/${h.runId}/extended/mdl/list-01").status == 404)
            check(h.client.exchange("POST", h.statusPath(mdl.statusUri), body = "x".toByteArray(),
                extraHeaders = listOf("content-length" to "1")).status == 404)
            revoked = mdl.statusUri to mdl.statusIndex
            revokedMdlPresentation = mdlPresentation to mdlNonce
        } finally {
            h.close()
        }

        // 7. Restart on the same durable state with a dedicated status list signer: the revocation survives, the
        //    reloaded allocator never reissues an allocated index, and the list is now signed by the status signer.
        ExtendedHarness(directory, provider, statusSigner = true, shared = h).use { restarted ->
            fun fetchRaw(uri: String): ByteArray {
                val response = restarted.client.exchange("GET", restarted.statusPath(uri))
                check(response.status == 200) { "status list after restart: ${response.status} ${String(response.body)}" }
                return response.body
            }
            fun fetch(uri: String): StatusListToken =
                verifyStatusListToken(String(fetchRaw(uri), Charsets.US_ASCII), restarted.statusPki.leafCert, uri, restarted.now)
            check(fetch(revoked.first).bit(revoked.second) == 1)
            val references = (1..3).map {
                val holder = generateEcP256()
                val token = restarted.pidMintedAccessToken(MDL_DOC_TYPE, "bg-citizen-restart-$it")
                val response = restarted.request(ExtendedCredentialKind.MDL, token, restarted.dpop(ExtendedCredentialKind.MDL, token),
                    restarted.proofBody(ExtendedCredentialKind.MDL, holder, restarted.nonce()))
                check(response.status == 200) { "mDL issuance after restart: ${response.status} ${String(response.body)}" }
                val json = JSON.readTree(response.body)
                IssuedMdl(json["status"]["uri"].asString(), json["status"]["idx"].asInt(), holder, decodeBase64Url(json["credential"].asString()))
            }
            val positions = references.map { it.uri to it.index }
            check(revoked !in positions && positions.toSet().size == positions.size)
            positions.forEach { (uri, index) -> check(fetch(uri).bit(index) == 0) }

            // Validation now pins the dedicated status root: the pre-restart revoked mDL stays REVOKED, a fresh one is
            // VALID, and the IACA no longer anchors the status list.
            val validation = extendedValidationService(restarted.app.extendedIssuerIdentifier, restarted.runId,
                restarted.mdlPki.rootCert, restarted.ehicPki.rootCert, restarted.ehicPki.leafCert,
                mdlStatusRoot = restarted.statusPki.rootCert, ehicStatusRoot = restarted.statusPki.rootCert)
            val (revokedPresentation, revokedNonce) = revokedMdlPresentation
            validation.validate(mdlValidationRequest(revokedPresentation, fetchRaw(revoked.first), revokedNonce,
                restarted.mdlPki.crl.encoded, restarted.now)).requireRevoked("revoked mDL after restart")
            val fresh = references.first()
            val freshNonce = presentationNonce()
            val freshRequest = mdlValidationRequest(walletMdlDeviceResponse(fresh.issuerSigned, fresh.holder, freshNonce),
                fetchRaw(fresh.uri), freshNonce, restarted.mdlPki.crl.encoded, restarted.now)
            validation.validate(freshRequest).requireValid("mDL issued after restart")
            val iacaAnchored = extendedValidationService(restarted.app.extendedIssuerIdentifier, restarted.runId,
                restarted.mdlPki.rootCert, restarted.ehicPki.rootCert, restarted.ehicPki.leafCert,
                mdlStatusRoot = restarted.mdlPki.rootCert, ehicStatusRoot = restarted.ehicPki.rootCert)
            check(iacaAnchored.validate(freshRequest).result == ValidationOutcome.INVALID)
        }
    } finally {
        Files.walk(directory).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}
