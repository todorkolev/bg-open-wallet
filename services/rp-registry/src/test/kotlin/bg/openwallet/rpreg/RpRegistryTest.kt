package bg.openwallet.rpreg

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.net.http.HttpResponse
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

private val TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "canonical-two-rps-and-channel-schema" to ::canonicalTwoRpsAndChannelSchema,
    "canonical-chain-rules-binding" to ::canonicalChainRulesBinding,
    "retrieval-restrictions-http" to ::retrievalRestrictionsHttp,
    "lifecycle-atomic-http" to ::lifecycleAtomicHttp,
    "post-authentication-state-ordering-http" to ::postAuthenticationStateOrderingHttp,
    "lifecycle-audit-recovery-tamper" to ::lifecycleAuditRecoveryTamper,
    "protected-audit-separation-unlinkability" to ::protectedAuditSeparationUnlinkability,
    "signed-chain-http" to ::signedChainHttp,
    "heartbeat-and-recovery-http" to ::heartbeatAndRecoveryHttp,
    "monotonic-publication-and-recovery-http" to ::monotonicPublicationAndRecoveryHttp,
    "concurrent-publication-cas-http" to ::concurrentPublicationCasHttp,
    "access-spki-binding-and-copies" to ::accessSpkiBindingAndCopies,
    "authorized-lookups-http" to ::authorizedLookupsHttp,
    "caller-controlled-retention-derived-http" to ::callerControlledRetentionDerivedHttp,
    "cacheable-no-use-graph-http" to ::cacheableNoUseGraphHttp,
    "disabled-boundaries-no-route" to ::disabledBoundariesNoRoute,
    "admission-policy-http" to ::admissionPolicyHttp,
    "request-lawful-basis-marker-rejected-http" to ::requestLawfulBasisMarkerRejectedHttp,
    "authenticated-framework-refusals-http" to ::authenticatedFrameworkRefusalsHttp,
    "internal-failure-is-not-refusal-http" to ::internalFailureIsNotRefusalHttp,
    "cross-store-crash-recovery" to ::crossStoreCrashRecovery,
    "production-entrypoint-wiring" to ::productionEntrypointWiring,
    "bounded-counterpart-responses" to ::boundedCounterpartResponses,
    "jcs-edge-cases" to ::jcsEdgeCases,
    "production-bean-closure" to ::productionBeanClosure,
    "obligation-map-completeness" to ::obligationMapCompleteness,
    "full-registrar-lifecycle" to ::fullRegistrarLifecycle,
    "full-registrar-refusals" to ::fullRegistrarRefusals,
    "full-actor-isolation" to ::fullRegistryActorIsolation,
)

fun main(args: Array<String>) {
    val selected = when {
        args.isEmpty() -> TESTS
        args.size == 2 && args[0] == "--test" -> linkedMapOf(args[1] to requireNotNull(TESTS[args[1]]) { "unknown test ${args[1]}" })
        else -> error("usage: RpRegistryTestKt [--test NAME]")
    }
    try {
        selected.forEach { (name, test) ->
            test()
            println("PASS $name")
        }
        println("PROOF rp-registry tests=${selected.size} transport=https-tls1.3 composition=RpRegistryApplication canon=embedded-machine-profile oracle=compiled-g1-policy")
    } finally {
        TestTls.cleanup()
    }
}

private fun canonicalTwoRpsAndChannelSchema() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val response = harness.current()
        check(response.statusCode() == 200)
        check(response.headers().firstValue("Content-Type").orElseThrow() == environment.oracle.currentResponseMediaType)
        val (_, envelope) = decodeCompact(response.body())
        val payload = envelope["payload"] as ObjectNode
        check(payload["registry_profile"].asString() == environment.oracle.registryProfile)
        check(payload["registration_certificate"].asString() == environment.oracle.registrationCertificate)
        val actual = payload["records"] as ArrayNode
        check(actual.size() == 2)
        actual.forEachIndexed { index, node ->
            val record = (node as ObjectNode).deepCopy().also { it.remove("access_certificate_reference") }
            val expected = environment.oracle.records[index].fields
            check(Jcs.encode(record).contentEquals(Jcs.encode(expected))) {
                "producer record differs from independent compiled-policy oracle at index $index"
            }
            val channel = record["channel"].asString()
            check(
                (channel == "ONLINE_OPENID4VP" && listOf("risk_class", "age_at_least_years", "derived_claim_only").none(record::has)) ||
                    (channel == "PROXIMITY_ISO_18013_5" && listOf("risk_class", "age_at_least_years", "derived_claim_only").all(record::has)),
            )
        }
        check((0 until actual.size()).map { actual[it]["use_case_id"].asString() } == environment.oracle.records.map(CanonRecord::useCaseId))
    }

    val canonicalPath = Path.of(System.getProperty("bgow.repository.root", "."))
        .resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
    val canonicalText = Files.readString(canonicalPath)
    val missing = canonicalText.replace("      identity_required: true\n", "", ignoreCase = false)
    check(runCatching { CanonicalRpProfile.parse(missing.byteInputStream()) }.isFailure)
    val extra = canonicalText.replace("      identity_required: true\n", "      identity_required: true\n      invented_field: forbidden\n")
    check(runCatching { CanonicalRpProfile.parse(extra.byteInputStream()) }.isFailure)
    println("PROOF exact two canon-parsed RPs, ordered independently, and missing/extra channel fields reject")
}

private fun canonicalChainRulesBinding() {
    val root = Path.of(System.getProperty("bgow.repository.root", "."))
    val canonical = Files.readString(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
    val profile = CanonicalRpProfile.parse(canonical.byteInputStream())
    check(profile.issuedAtFutureSkewMinutes == 5L)
    val chainSection = canonical.substringAfter("  monotonic_signed_chain_contract:\n")
        .substringBefore("  digests:\n")
    val chainLines = chainSection.lines()
    val leaves = chainLines.mapIndexedNotNull { index, line ->
        val trimmed = line.trim()
        val content = trimmed.removePrefix("- ")
        when {
            trimmed.isEmpty() || trimmed.endsWith(':') -> null
            trimmed.startsWith("- ") && ':' !in content -> ChainLeaf(index, "list-item@${index + 1}")
            ": " in content -> ChainLeaf(index, "${content.substringBefore(": ")}@${index + 1}")
            else -> error("unclassified canonical chain leaf at line ${index + 1}: $trimmed")
        }
    }
    check(leaves.isNotEmpty())
    check(profile.canonicalChainLeafCount == leaves.size) {
        "parser consumed ${profile.canonicalChainLeafCount} leaves but canon discovery found ${leaves.size}"
    }
    check(profile.runIdOctets == 16)
    val addedRule = canonical.replace(
        "  monotonic_signed_chain_contract:\n",
        "  monotonic_signed_chain_contract:\n    review_added_unbound_rule: MUST_FAIL_COMPLETENESS_CONTROL\n",
    )
    check(runCatching { CanonicalRpProfile.parse(addedRule.byteInputStream()) }.isFailure) {
        "canon-added unbound chain rule did not fail the completeness control"
    }
    println("CHAIN_LEAF_ENUMERATION ${leaves.joinToString(",") { it.label }}")
    println("PROOF canon-driven chain leaves=${leaves.size}; parser consumed every discovered scalar/list leaf, and an added unbound rule rejects")
}

private data class ChainLeaf(val lineIndex: Int, val label: String)

private fun retrievalRestrictionsHttp() {
    val environment = TestEnvironment()
    val canonical = Files.readString(
        Path.of(System.getProperty("bgow.repository.root", ".")).resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"),
    )
    check(runCatching {
        CanonicalRpProfile.parse(canonical.replace(
            "        origin: \"https://trust.bg-open-wallet.test\"",
            "        origin: \"http://trust.bg-open-wallet.test\"",
        ).byteInputStream())
    }.isFailure) { "non-HTTPS RP retrieval origin passed the canonical parser" }
    check(runCatching {
        CanonicalRpProfile.parse(canonical.replace(
            "      transport: TLS_1_3_NORMAL_HOSTNAME_VALIDATION",
            "      transport: TLS_1_2_NO_HOSTNAME_VALIDATION",
        ).byteInputStream())
    }.isFailure) { "non-canonical retrieval transport passed the canonical parser" }
    check(runCatching { HttpHarness(environment, mapOf("server.ssl.enabled" to "false")).close() }.isFailure) {
        "the startup transport binding accepted a plaintext listener"
    }
    check(runCatching {
        HttpHarness(environment, mapOf("server.ssl.enabled-protocols" to "TLSv1.2")).close()
    }.isFailure) { "the startup transport binding accepted a TLS-1.2 listener" }
    HttpHarness(environment).use { harness ->
        check(environment.profile.retrievalMethod == "GET")
        check(environment.profile.retrievalRestrictions == RetrievalRestriction.entries.toSet())
        check(environment.profile.retrievalOrigin == URI("https://$CANONICAL_RETRIEVAL_HOST"))
        check(environment.profile.retrievalTransport == "TLS_1_3_NORMAL_HOSTNAME_VALIDATION")
        while (harness.service().diagnosticState().projections.size < environment.profile.chainObjectCardinalityMaximum + 1) {
            val before = harness.service().diagnosticState().projections.size
            val (_, currentEnvelope) = decodeCompact(harness.current().body())
            environment.clock.now = Instant.parse(currentEnvelope["issued_at"].asString())
                .plus(Duration.ofMinutes(environment.profile.heartbeatMinutes))
            harness.service().heartbeatIfDue()
            check(harness.service().diagnosticState().projections.size == before + 1) {
                "failed to create the successor that crosses the page cardinality cap"
            }
        }
        val crossingTarget = environment.profile.chainObjectCardinalityMaximum.toLong()
        val paths = listOf(
            environment.profile.currentPathTemplate.replace("{run_id}", RUN_ID),
            environment.profile.chainPagePathTemplate.replace("{run_id}", RUN_ID)
                .replace("{first_sequence}", "0").replace("{target_head_sequence}", crossingTarget.toString()),
            environment.profile.successorsPagePathTemplate.replace("{run_id}", RUN_ID)
                .replace("{after_sequence}", "-1").replace("{target_head_sequence}", crossingTarget.toString()),
        )
        paths.forEachIndexed { index, path ->
            val positive = harness.exchange("GET", path)
            check(positive.statusCode() == 200)
            val expectedMediaType = if (index == 0) environment.profile.currentResponseMediaType else environment.profile.chainResponseMediaType
            check(positive.headers().firstValue("Content-Type").orElseThrow() == expectedMediaType)
            if (index == 0) {
                check(positive.headers().firstValue("Cache-Control").orElseThrow() == environment.profile.currentResponseCacheControl)
            } else {
                val page = responseJson(positive)
                val objects = page["objects"] as ArrayNode
                check(page.propertyNames().toSet() == environment.profile.chainResponseExactFields.toSet())
                check(objects.size() == environment.profile.chainObjectCardinalityMaximum && page["has_more"].asBoolean()) {
                    "a request crossing the ${environment.profile.chainObjectCardinalityMaximum}-object cap was not truncated"
                }
            }
            check(harness.exchange("HEAD", path).statusCode() == 405) {
                "HEAD retrieval was not rejected as the canon's GET-only method requires"
            }
            requireCode(
                harness.exchange("GET", path, headers = mapOf("Authorization" to "Bearer prohibited")),
                403,
                RefusalCode.REQUEST_CREDENTIALS_PROHIBITED,
            )
            requireCode(harness.exchange("GET", path, headers = mapOf("Cookie" to "session=prohibited")), 403, RefusalCode.WRONG_BODY)
            requireCode(harness.exchange("GET", "$path?trace=prohibited"), 403, RefusalCode.WRONG_BODY)
            requireCode(harness.exchange("GET", "$path?redirect_uri=https%3A%2F%2Fexample.test"), 403, RefusalCode.WRONG_BODY)
            check(harness.exchange("GET", "$path%23fragment").statusCode() == 404) {
                "an encoded fragment-like path reached a retrieval handler"
            }
            check(harness.exchange("GET", "$path/RP-SYN-EGOV-LOGIN").statusCode() == 404) {
                "a business identifier path reached a retrieval handler"
            }
        }
        paths.forEach { path ->
            val wrongRun = path.replace(RUN_ID, "BBBBBBBBBBBBBBBBBBBBBB")
            check(harness.exchange("GET", wrongRun).statusCode() == 404) {
                "a wrong run identifier bypassed a parsed route template"
            }
        }
        requireCode(
            harness.exchange(
                "GET",
                environment.profile.chainPagePathTemplate.replace("{run_id}", RUN_ID)
                    .replace("{first_sequence}", "not-a-sequence").replace("{target_head_sequence}", "0"),
            ),
            403,
            RefusalCode.WRONG_BODY,
        )
        val currentPath = paths.first()
        requireCode(
            harness.exchange("GET", currentPath, headers = mapOf("Host" to "$CANONICAL_RETRIEVAL_HOST:${harness.port()}")),
            403,
            RefusalCode.WRONG_ORIGIN,
        )
        val plainHttp = java.net.http.HttpClient.newHttpClient()
        check(runCatching {
            plainHttp.send(
                java.net.http.HttpRequest.newBuilder(URI("http://127.0.0.1:${harness.port()}$currentPath")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
        }.isFailure) { "plain HTTP reached the TLS-only listener" }
        plainHttp.close()

        val tls12 = java.net.http.HttpClient.newBuilder().sslContext(harness.sslContext())
            .sslParameters(SSLParameters().also { it.protocols = arrayOf("TLSv1.2") }).build()
        check(runCatching {
            tls12.send(
                java.net.http.HttpRequest.newBuilder(URI("https://$CANONICAL_RETRIEVAL_HOST:${harness.port()}$currentPath")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
        }.isFailure) { "TLS 1.2 reached the TLS-1.3-only listener" }
        tls12.close()

        val strictWrongHostname = java.net.http.HttpClient.newBuilder().sslContext(harness.sslContext()).build()
        check(runCatching {
            strictWrongHostname.send(
                java.net.http.HttpRequest.newBuilder(URI("https://127.0.0.1:${harness.port()}$currentPath")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
        }.isFailure) { "normal hostname validation accepted 127.0.0.1 for the canonical DNS certificate" }
        strictWrongHostname.close()

        (harness.sslContext().socketFactory.createSocket("127.0.0.1", harness.port()) as SSLSocket).use { socket ->
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.startHandshake()
            socket.outputStream.write(
                "GET $currentPath HTTP/1.1\r\nHost: wrong-origin.bg-open-wallet.test\r\nConnection: close\r\n\r\n"
                    .toByteArray(StandardCharsets.US_ASCII),
            )
            socket.outputStream.flush()
            val response = socket.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
            check(response.startsWith("HTTP/1.1 403") && RefusalCode.WRONG_ORIGIN.name in response) {
                "wrong-origin TLS request did not reach and trigger the origin guard: $response"
            }
        }
    }
    listOf(
        environment.profile.copy(currentResponseMaximumBytes = 1) to { harness: HttpHarness -> harness.current() },
        environment.profile.copy(chainObjectMaximumBytes = 1) to { harness: HttpHarness -> harness.chain(0, 0) },
        environment.profile.copy(chainResponseMaximumBytesPerPage = 1) to { harness: HttpHarness -> harness.chain(0, 0) },
    ).forEach { (boundaryProfile, request) ->
        HttpHarness(TestEnvironment(profile = boundaryProfile)).use { boundaryHarness ->
            requireCode(request(boundaryHarness), 503, RefusalCode.RECOVERY_CHAIN_INVALID)
        }
    }
    println("PROOF parsed current/chain/successor templates, run binding, response media/cache/shape caps, exact 121-object input truncates to 120, each byte-cap guard receives an over-limit input, and complete HTTPS origin/TLS1.3 plus GET-only/credential-cookie/query/fragment/redirect/business-ID restrictions bind actual routes")
}

private fun lifecycleAtomicHttp() {
    val counterpart = TestAuditCounterpart()
    val environment = TestEnvironment(auditCounterpart = counterpart)
    lateinit var committed: PreparedLifecycle
    lateinit var committedResponse: ByteArray
    HttpHarness(environment).use { harness ->
        val genesis = harness.current().body()
        environment.signer.failNext.set(true)
        val failed = harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "lifecycle-atomic-0001")
        requireCode(failed, 503, RefusalCode.SIGNER_UNAVAILABLE)
        check(harness.current().body().contentEquals(genesis)) { "signer failure changed current head" }

        committed = harness.prepareLifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "lifecycle-atomic-0001")
        requireCode(
            harness.sendLifecycle(committed.copy(headers = committed.headers - "X-Request-ID")),
            403,
            RefusalCode.MISSING_APPROVAL,
        )
        requireCode(
            harness.sendLifecycle(committed.copy(headers = committed.headers + ("X-Request-ID" to "request-lifecycle-altered-0001"))),
            403,
            RefusalCode.INVALID_APPROVAL,
        )
        counterpart.failNext = true
        requireCode(harness.sendLifecycle(committed), 503, RefusalCode.RECOVERY_CHAIN_INVALID)
        check(harness.current().body().contentEquals(genesis) && environment.persistedAudit()?.lifecycleChanges.orEmpty().isEmpty()) {
            "unavailable canonical audit counterpart changed registry or audit state"
        }
        val success = harness.sendLifecycle(committed)
        check(success.statusCode() == 200 && responseJson(success)["sequence"].asLong() == 1L)
        committedResponse = success.body().copyOf()
        val published = harness.current().body()
        check(!published.contentEquals(genesis))
        check(statusFromCurrent(published, "RP-SYN-EGOV-LOGIN") == "SUSPENDED")
        val retry = harness.sendLifecycle(committed)
        check(retry.statusCode() == 200 && retry.body().contentEquals(committedResponse)) {
            "identical idempotent retry did not return the committed outcome"
        }
        val record = environment.persistedAudit()!!.lifecycleChanges.single()
        check(record.requestIdDigest.matches(Regex("^[0-9a-f]{64}$")) &&
            record.idempotencyKeyDigest.matches(Regex("^[0-9a-f]{64}$")) &&
            record.priorStatus == PublicLifecycle.REGISTERED && record.targetStatus == PublicLifecycle.SUSPENDED &&
            record.makerKeyId == environment.keys.authorities.maker.keyId && record.checkerKeyId == environment.keys.authorities.checker.keyId &&
            record.projectionSequence == 1L && record.compactJwsSha256 == sha256Hex(published))
        val conflict = harness.prepareLifecycle("RP-SYN-EGOV-LOGIN", "REGISTERED", "lifecycle-atomic-0001")
        requireCode(harness.sendLifecycle(conflict), 409, RefusalCode.IDEMPOTENCY_CONFLICT)
        check(environment.persistedAudit()!!.lifecycleChanges == listOf(record)) { "idempotency conflict appended an audit record" }

        val duplicateRequest = harness.prepareLifecycle(
            "RP-SYN-AGE-CHECK", "CANCELLED", "lifecycle-atomic-distinct-key",
            requestId = committed.headers.getValue("X-Request-ID"),
        )
        requireCode(harness.sendLifecycle(duplicateRequest), 409, RefusalCode.IDEMPOTENCY_CONFLICT)
        check(environment.persistedAudit()!!.lifecycleChanges == listOf(record)) {
            "globally duplicate request ID reached persistent state"
        }

        val invalid = harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "lifecycle-atomic-0002")
        requireCode(invalid, 409, RefusalCode.INVALID_TRANSITION)
        check(harness.current().body().contentEquals(published)) { "invalid transition changed current head" }

        val directCancellation = harness.lifecycle("RP-SYN-AGE-CHECK", "CANCELLED", "lifecycle-atomic-0003")
        check(directCancellation.statusCode() == 200)
        val terminal = harness.lifecycle("RP-SYN-AGE-CHECK", "REGISTERED", "lifecycle-atomic-0004")
        requireCode(terminal, 409, RefusalCode.INVALID_TRANSITION)
    }
    val restartClock = MutableClock(environment.clock.now.plusSeconds(PROOF_MAX_LIFETIME_SECONDS + 1))
    val wrongKeyRestart = TestEnvironment(
        clock = restartClock,
        signer = environment.signer,
        keys = environment.keys,
        registryPersistence = environment.registryPersistence,
        auditStore = environment.auditStore,
        auditCounterpart = TestAuditCounterpart(),
        access = environment.access,
    )
    check(runCatching { HttpHarness(wrongKeyRestart).close() }.isFailure) {
        "restart with an unrelated audit-dsse-signer unexpectedly authenticated persisted rows"
    }
    val restarted = wrongKeyRestart.copy(auditCounterpart = counterpart)
    HttpHarness(restarted).use { recovered ->
        val retryAfterRestartAndProofExpiry = recovered.sendLifecycle(committed)
        check(retryAfterRestartAndProofExpiry.statusCode() == 200 &&
            retryAfterRestartAndProofExpiry.body().contentEquals(committedResponse))
        check(environment.persistedAudit()!!.lifecycleChanges.size == 2) {
            "retry changed the two committed lifecycle records after recovery"
        }
    }
    // Realistic multi-second four-eyes approval latency is accepted within the bounded window,
    // while sub-second effective_at and out-of-window timestamps are rejected.
    val delayedEnv = TestEnvironment()
    HttpHarness(delayedEnv).use { delayedHarness ->
        val approvedAt = delayedEnv.clock.now.plusSeconds(10)
        delayedEnv.clock.now = approvedAt
        val delayed = delayedHarness.prepareLifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "lifecycle-delayed-0005", at = approvedAt)
        delayedEnv.clock.now = approvedAt.plusSeconds(30)
        val delayedResponse = delayedHarness.sendLifecycle(delayed)
        check(delayedResponse.statusCode() == 200 && decodeCompact(delayedHarness.current().body()).second["issued_at"].asString() == approvedAt.toString()) {
            "multi-second delayed lifecycle approval was rejected: ${delayedResponse.statusCode()}"
        }
        val subSecond = delayedHarness.prepareLifecycle("RP-SYN-EGOV-LOGIN", "REGISTERED", "lifecycle-subsec-0006", at = delayedEnv.clock.now.plusMillis(500))
        requireCode(delayedHarness.sendLifecycle(subSecond), 403, RefusalCode.INVALID_APPROVAL)
        val tooOld = delayedHarness.prepareLifecycle(
            "RP-SYN-EGOV-LOGIN", "REGISTERED", "lifecycle-too-old-0007",
            at = delayedEnv.clock.now.minusSeconds(PROOF_MAX_LIFETIME_SECONDS + 1),
        )
        requireCode(delayedHarness.sendLifecycle(tooOld), 403, RefusalCode.INVALID_APPROVAL)
        val tooFuture = delayedHarness.prepareLifecycle(
            "RP-SYN-EGOV-LOGIN", "REGISTERED", "lifecycle-too-future-0008",
            at = delayedEnv.clock.now.plus(Duration.ofMinutes(delayedEnv.profile.issuedAtFutureSkewMinutes)).plusSeconds(1),
        )
        requireCode(delayedHarness.sendLifecycle(tooFuture), 403, RefusalCode.INVALID_APPROVAL)
    }
    println("PROOF four-eyes lifecycle change closes through an external audit-dsse-signer CTR-036/037/038 receipt before the registry projection commits; a new application composition with the same independently configured signer recovers and retries after proof expiry byte-identically, while unrelated signer material fails recovery; duplicate idempotency and globally duplicate request IDs reject before persistence; direct cancellation/terminality hold")
}

private fun postAuthenticationStateOrderingHttp() {
    val environment = TestEnvironment()
    lateinit var committed: PreparedLifecycle
    HttpHarness(environment).use { harness ->
        committed = harness.prepareLifecycle(
            "RP-SYN-EGOV-LOGIN", "SUSPENDED", "ordering-committed-key-0001",
            requestId = "ordering-committed-request-0001",
        )
        check(harness.sendLifecycle(committed).statusCode() == 200)

        fun invalidForAge(idempotency: String, requestId: String): HttpResponse<ByteArray> {
            val prepared = harness.prepareLifecycle(
                "RP-SYN-AGE-CHECK", "CANCELLED", idempotency, requestId = requestId,
            )
            val invalidMaker = corruptCompactSignature(prepared.headers.getValue("X-BGOW-Maker-Approval"))
            return harness.sendLifecycle(prepared.copy(headers = prepared.headers + ("X-BGOW-Maker-Approval" to invalidMaker)))
        }

        val colliding = invalidForAge(
            committed.headers.getValue("Idempotency-Key"), committed.headers.getValue("X-Request-ID"),
        )
        val unused = invalidForAge("ordering-unused-key-0000001", "ordering-unused-request-0001")
        val unknown = harness.prepareLifecycle(
            "RP-SYN-UNKNOWN", "CANCELLED", "ordering-unknown-key-00001", requestId = "ordering-unknown-request-0001",
        ).let { prepared ->
            val invalidMaker = corruptCompactSignature(prepared.headers.getValue("X-BGOW-Maker-Approval"))
            harness.sendLifecycle(prepared.copy(headers = prepared.headers + ("X-BGOW-Maker-Approval" to invalidMaker)))
        }
        requireCode(colliding, 403, RefusalCode.INVALID_APPROVAL)
        requireCode(unused, 403, RefusalCode.INVALID_APPROVAL)
        requireCode(unknown, 403, RefusalCode.INVALID_APPROVAL)
        check(colliding.body().contentEquals(unused.body())) {
            "invalid approvals received different responses based on another RP's committed history"
        }
        check(colliding.body().contentEquals(unknown.body())) {
            "invalid approvals enumerated registry membership"
        }
        check(environment.persistedAudit()!!.lifecycleChanges.size == 1)
    }
    println("PROOF invalidly signed requests with a marker committed for the other RP, an unused marker, and an unknown RP return the same 403 INVALID_APPROVAL body; registry membership and prior-state digest lookup occur only after both approvals authenticate")
}

private fun corruptCompactSignature(compact: String): String {
    val segments = compact.split('.')
    check(segments.size == 3 && segments[2].isNotEmpty())
    val signature = segments[2]
    val corrupted = (if (signature[0] == 'A') 'B' else 'A') + signature.drop(1)
    return "${segments[0]}.${segments[1]}.$corrupted"
}

private fun lifecycleAuditRecoveryTamper() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        check(harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "audit-recovery-0001").statusCode() == 200)
        check(harness.lifecycle("RP-SYN-EGOV-LOGIN", "REGISTERED", "audit-recovery-0002").statusCode() == 200)
        check(statusFromCurrent(harness.current().body(), "RP-SYN-EGOV-LOGIN") == "REGISTERED")
    }
    val stored = requireNotNull(environment.persisted())
    val audit = requireNotNull(environment.persistedAudit())
    check(stored.projections.size == 3 && audit.lifecycleChanges.size == 2 &&
        stored.statuses.getValue("RP-SYN-EGOV-LOGIN") == PublicLifecycle.REGISTERED)
    val first = audit.lifecycleChanges[0]
    val second = audit.lifecycleChanges[1]
    val tampered = linkedMapOf(
        "deleted" to audit.copy(lifecycleChanges = emptyList()),
        "duplicated" to audit.copy(lifecycleChanges = listOf(first, first, second)),
        "reordered" to audit.copy(lifecycleChanges = listOf(second, first)),
        "altered-target-status" to audit.copy(
            lifecycleChanges = listOf(first.copy(targetStatus = PublicLifecycle.CANCELLED), second),
        ),
        "altered-request-id-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(requestIdDigest = "a".repeat(64)), second),
        ),
        "altered-idempotency-key-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(idempotencyKeyDigest = "b".repeat(64)), second),
        ),
        "altered-body-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(requestBodyDigest = "c".repeat(64)), second),
        ),
        "altered-maker-approval-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(makerApprovalDigest = "d".repeat(64)), second),
        ),
        "altered-checker-approval-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(checkerApprovalDigest = "e".repeat(64)), second),
        ),
        "altered-record-authentication" to audit.copy(
            lifecycleChanges = listOf(first.copy(recordAuthenticationDigest = "f".repeat(64)), second),
        ),
        "altered-evidence-digest" to audit.copy(
            lifecycleChanges = listOf(first.copy(auditEvidenceDigest = "0".repeat(64)), second),
        ),
        "altered-dsse-envelope" to audit.copy(
            lifecycleChanges = listOf(first.copy(auditClosureEnvelope = ExactBytes("{}".toByteArray())), second),
        ),
    )
    tampered.forEach { (name, changedAudit) -> assertRecoveryRefusesAuditTamper(environment, name, stored, changedAudit) }
    println("PROOF compensating REGISTERED->SUSPENDED->REGISTERED deltas require the complete ordered audit; structural, projection-correlated and every audit-only field tamper refuses recovery")
}

private fun assertRecoveryRefusesAuditTamper(
    environment: TestEnvironment,
    name: String,
    state: PersistedRegistry,
    audit: PersistedSecurityAudit,
) {
    val failure = runCatching {
        HttpHarness(environment.withFixedPersistence(state, audit)).close()
    }.exceptionOrNull() ?: error("$name lifecycle-audit tamper was accepted during recovery")
    val refusal = generateSequence(failure as Throwable?) { it.cause }
        .filterIsInstance<RegistryRefusal>()
        .firstOrNull { it.code == RefusalCode.RECOVERY_CHAIN_INVALID }
    check(refusal != null) { "$name recovery failure was not attributed to RECOVERY_CHAIN_INVALID: $failure" }
    println("AUDIT_TAMPER case=$name result=REFUSED code=${refusal.code}")
}

private fun protectedAuditSeparationUnlinkability() {
    val environment = TestEnvironment()
    val commonMakerJti = "review-shared-maker-jti-0001"
    val commonCheckerJti = "review-shared-checker-jti-001"
    HttpHarness(environment).use { harness ->
        val egov = harness.prepareLifecycle(
            "RP-SYN-EGOV-LOGIN", "SUSPENDED", "audit-egov-distinct-0001",
            requestId = "audit-egov-request-000001", makerJti = commonMakerJti, checkerJti = commonCheckerJti,
        )
        val age = harness.prepareLifecycle(
            "RP-SYN-AGE-CHECK", "CANCELLED", "audit-age-distinct-00002",
            requestId = "audit-age-request-000002", makerJti = commonMakerJti, checkerJti = commonCheckerJti,
        )
        check(harness.sendLifecycle(egov).statusCode() == 200)
        check(harness.sendLifecycle(age).statusCode() == 200)
    }
    val registry = requireNotNull(environment.persisted())
    val audit = requireNotNull(environment.persistedAudit())
    check(PersistedRegistry::class.java.declaredFields.filterNot { it.isSynthetic }.map { it.name }.toSet() ==
        setOf("statuses", "projections")) { "audit leaked back into the registry aggregate" }
    check(PersistedSecurityAudit::class.java.declaredFields.filterNot { it.isSynthetic }.map { it.name }.toSet() ==
        setOf("lifecycleChanges"))
    check(environment.registryPersistence !== environment.auditStore) {
        "registry and protected audit resolve to the same backing object"
    }
    check(environment.registryPersistence::class.java != environment.auditStore::class.java) {
        "registry and protected audit resolve to the same backing implementation"
    }
    check(LifecycleChangeRecord::class.java.declaredFields.filterNot { it.isSynthetic }.none {
        it.name in setOf("requestBody", "makerApproval", "checkerApproval", "requestId", "idempotencyKey")
    }) { "protected audit retained a request/approval payload or caller-selected identifier" }
    check(LifecycleChangeRecord::class.java.declaredFields.filterNot { it.isSynthetic }
        .filter { it.type == ExactBytes::class.java }.map { it.name } == listOf("auditClosureEnvelope")) {
        "only the externally signed canonical audit closure may retain exact bytes"
    }
    val callerBoundColumns = audit.lifecycleChanges.map { row ->
        setOf(
            row.requestIdDigest, row.idempotencyKeyDigest, row.requestBodyDigest,
            row.makerApprovalDigest, row.checkerApprovalDigest, row.recordAuthenticationDigest,
        )
    }
    check(callerBoundColumns.size == 2 && callerBoundColumns[0].intersect(callerBoundColumns[1]).isEmpty()) {
        "cross-RP equality join survived in protected caller-bound audit digests"
    }
    val allPersistedText = (registry.projections.flatMap { it.bytes().asIterable() }.toByteArray()
        .toString(StandardCharsets.US_ASCII) + audit.toString())
    listOf(commonMakerJti, commonCheckerJti, "audit-egov-request-000001", "audit-age-request-000002").forEach { marker ->
        check(marker !in allPersistedText) { "caller-selected cross-RP marker persisted: $marker" }
    }
    println("CROSS_RP_JOIN_ATTEMPT stores=distinct-registry-and-protected-audit shared_maker_jti=$commonMakerJti shared_checker_jti=$commonCheckerJti result=NO_EQUAL_CALLER_BOUND_DIGEST_AND_NO_PAYLOAD")
}

private fun signedChainHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val genesisResponse = harness.current()
        val genesis = genesisResponse.body()
        verifyProjectionIndependently(environment, genesis, 0, null)
        check(harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "signed-chain-0001").statusCode() == 200)
        val successor = harness.current().body()
        verifyProjectionIndependently(environment, successor, 1, genesis)
        val chain = harness.chain(0, 1)
        check(chain.statusCode() == 200)
        val page = responseJson(chain)
        check(page.propertyNames().toSet() == setOf(
            "schema_version", "artifact_id", "profile_id", "run_id", "first_sequence", "last_sequence",
            "target_head_sequence", "target_head_digest", "has_more", "objects",
        ))
        check((page["objects"] as ArrayNode).size() == 2 && page["target_head_digest"].asString() == sha256Hex(successor))
    }
    println("PROOF exact JCS header/payload, ES256 low-S P1363, 24h validity, payload digest and ASCII predecessor chain over HTTP")
}

private fun heartbeatAndRecoveryHttp() {
    val environment = TestEnvironment()
    val genesis: ByteArray
    val heartbeat: ByteArray
    HttpHarness(environment).use { harness ->
        genesis = harness.current().body().copyOf()
        environment.clock.now = RUN_START.plus(Duration.ofMinutes(environment.oracle.heartbeatMinutes)).minusSeconds(1)
        check(!harness.service().heartbeatIfDue() && harness.current().body().contentEquals(genesis)) {
            "heartbeat published before the canonical interval"
        }
        environment.clock.now = RUN_START.plus(Duration.ofMinutes(environment.oracle.heartbeatMinutes))
        heartbeat = awaitCurrentSequence(harness, 1).copyOf()
        val (_, genesisEnvelope) = decodeCompact(genesis)
        val (_, heartbeatEnvelope) = decodeCompact(heartbeat)
        check(Jcs.encode(genesisEnvelope["payload"]).contentEquals(Jcs.encode(heartbeatEnvelope["payload"])))
        verifyProjectionIndependently(environment, heartbeat, 1, genesis)
    }
    HttpHarness(environment).use { recovered ->
        check(recovered.current().body().contentEquals(heartbeat))
        check(recovered.chain(0, 1).statusCode() == 200)
    }

    val stored = environment.persisted() ?: error("missing persisted chain")
    val corrupt = stored.copy(projections = listOf(stored.projections.last()))
    val badEnvironment = environment.withFixedPersistence(corrupt, requireNotNull(environment.persistedAudit()))
    check(runCatching { HttpHarness(badEnvironment).close() }.isFailure) { "gap recovery did not fail closed" }
    val alteredBytes = stored.projections.first().bytes().also { bytes -> bytes[bytes.lastIndex] = (bytes.last() xor 1) }
    val altered = stored.projections.toMutableList().also { it[0] = ExactBytes(alteredBytes) }
    check(runCatching {
        HttpHarness(environment.withFixedPersistence(stored.copy(projections = altered), requireNotNull(environment.persistedAudit()))).close()
    }.isFailure) {
        "signature-corrupt recovery did not fail closed"
    }
    println("PROOF unchanged heartbeat stays absent one second before and publishes at the parsed 15m boundary; restart continuity, gap and signature corruption fail closed")
}

private fun monotonicPublicationAndRecoveryHttp() {
    val environment = TestEnvironment()
    val monotonicHead: ByteArray
    HttpHarness(environment).use { harness ->
        environment.clock.now = RUN_START.plus(Duration.ofHours(1))
        check(harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "monotonic-chain-0001").statusCode() == 200)
        monotonicHead = harness.current().body().copyOf()

        environment.clock.now = RUN_START.plus(Duration.ofMinutes(30))
        val decreasing = harness.lifecycle("RP-SYN-EGOV-LOGIN", "REGISTERED", "monotonic-chain-0002")
        requireCode(decreasing, 403, RefusalCode.INVALID_APPROVAL)
        check(harness.current().body().contentEquals(monotonicHead)) { "decreasing publication changed current head" }
    }

    val stored = environment.persisted() ?: error("missing persisted monotonic chain")
    val (_, priorEnvelope) = decodeCompact(stored.projections.last().bytes())
    val injected = priorEnvelope.deepCopy().also { envelope ->
        val issued = RUN_START.plus(Duration.ofMinutes(30))
        envelope.put("sequence", stored.projections.size.toLong())
        envelope.put("issued_at", issued.toString())
        envelope.put("expires_at", issued.plus(Duration.ofHours(environment.oracle.signedValidityHours)).toString())
        envelope.put("previous_digest", sha256Hex(stored.projections.last().bytes()))
    }
    val injectedCompact = ProjectionCodec(environment.profile, environment.signer).sign(injected)
    val decreasingState = stored.copy(projections = stored.projections + injectedCompact)
    environment.clock.now = RUN_START.plus(Duration.ofHours(1))
    check(runCatching {
        HttpHarness(environment.withFixedPersistence(decreasingState, requireNotNull(environment.persistedAudit()))).close()
    }.isFailure) { "validly signed decreasing-time recovery did not fail closed" }

    environment.clock.now = RUN_START.plus(Duration.ofMinutes(30))
    check(runCatching {
        HttpHarness(environment.withFixedPersistence(stored, requireNotNull(environment.persistedAudit()))).close()
    }.isFailure) { "future-dated recovery head beyond canonical five-minute skew did not fail closed" }
    environment.clock.now = RUN_START.plus(Duration.ofMinutes(55))
    HttpHarness(environment.withFixedPersistence(stored, requireNotNull(environment.persistedAudit()))).use { withinSkew ->
        check(withinSkew.current().statusCode() == 200)
    }
    println("PROOF publication rejects rollback; recovery independently rejects decreasing time and >5m future heads while accepting exact 5m skew")
}

private fun concurrentPublicationCasHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { first ->
        HttpHarness(environment).use { second ->
            val genesis = first.current().body().copyOf()
            check(second.current().body().contentEquals(genesis))
            val start = CountDownLatch(1)
            Executors.newFixedThreadPool(2).use { executor ->
                val egov = executor.submit<HttpResponse<ByteArray>> {
                    start.await()
                    first.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "cas-egov-publisher-0001")
                }
                val age = executor.submit<HttpResponse<ByteArray>> {
                    start.await()
                    second.lifecycle("RP-SYN-AGE-CHECK", "CANCELLED", "cas-age-publisher-0002")
                }
                start.countDown()
                val responses = listOf(egov.get(), age.get())
                check(responses.map { it.statusCode() }.sorted() == listOf(200, 503)) {
                    "concurrent publishers did not produce exactly one committed successor and one CAS refusal"
                }
                val rejected = responses.single { it.statusCode() == 503 }
                requireCode(rejected, 503, RefusalCode.RECOVERY_CHAIN_INVALID)
                val winningFirst = responses[0].statusCode() == 200
                val winner = if (winningFirst) first else second
                val loser = if (winningFirst) second else first
                check(decodeCompact(winner.current().body()).second["sequence"].asLong() == 1L)
                // The loser is not permanently poisoned: it reloads and re-verifies the durable winner.
                val converged = loser.current()
                check(converged.statusCode() == 200 && converged.body().contentEquals(winner.current().body())) {
                    "CAS loser did not converge on the verified durable winner"
                }
            }
        }
    }
    val stored = environment.persisted() ?: error("missing CAS-persisted registry")
    check(stored.projections.size == 2) { "parallel sequence-1 heads were persisted" }
    HttpHarness(environment).use { recovered ->
        val current = recovered.current()
        check(current.statusCode() == 200 && decodeCompact(current.body()).second["sequence"].asLong() == 1L)
        val egov = statusFromCurrent(current.body(), "RP-SYN-EGOV-LOGIN")
        val age = statusFromCurrent(current.body(), "RP-SYN-AGE-CHECK")
        check((egov == "SUSPENDED") xor (age == "CANCELLED")) {
            "CAS recovery did not contain exactly one of the two competing decisions"
        }
    }
    println("PROOF two live instances loaded one genesis and concurrently proposed distinct sequence-1 heads; namespace/prior-digest CAS committed exactly one, rejected the loser, which then reloaded and served the verified winner, and recovery served one head")
}

private fun accessSpkiBindingAndCopies() {
    val environment = TestEnvironment()
    val first = environment.access.first()
    val leafSnapshot = first.leafDer()
    first.leafDer().fill(0)
    first.rootDer().fill(0)
    first.crlDer().fill(0)
    check(first.leafDer().contentEquals(leafSnapshot))
    HttpHarness(environment).use { harness ->
        val (_, envelope) = decodeCompact(harness.current().body())
        val record = (envelope["payload"]["records"] as ArrayNode).first { it["use_case_id"].asString() == first.useCaseId }
        val reference = record["access_certificate_reference"]
        check(reference["leaf_spki_sha256"].asString() == first.reference.leafSpkiSha256)
        check(reference["binding"]["allowed_attributes_sha256"].asString() == first.reference.binding.allowedAttributesSha256)
    }
    val bad = AccessArtifact(
        first.useCaseId, first.leafDer(), first.rootDer(), first.crlDer(),
        first.reference.copy(leafSpkiSha256 = "0".repeat(64)), first.crlSha256, first.crlThisUpdate, first.crlNextUpdate, first.status,
    )
    val badAccess = environment.access.map { if (it.useCaseId == bad.useCaseId) bad else it }
    check(runCatching { HttpHarness(environment.copy(access = badAccess)).close() }.isFailure)
    println("PROOF finished access-CA leaf DER/SPKI/policy binding is locally validated; byte arrays copy at both boundaries")
}

private fun authorizedLookupsHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val rights = harness.lookup("RP-SYN-EGOV-LOGIN", "RIGHTS_TS7", "lookup-rights-0001")
        check(rights.statusCode() == 200)
        val rightsBody = responseJson(rights)
        check(rightsBody["uri"].asString() == environment.oracle.byUseCase.getValue("RP-SYN-EGOV-LOGIN").fields["rights_uri"].asString())
        check(rightsBody["outcome"].asString() == "CONTACT_RESOLVED_NOT_DELIVERED")
        val dpa = harness.lookup("RP-SYN-AGE-CHECK", "DPA_REPORT_TS8", "lookup-dpa-report-0002")
        check(dpa.statusCode() == 200) {
            "DPA lookup returned ${dpa.statusCode()}: ${dpa.body().toString(StandardCharsets.UTF_8)}"
        }
        check(responseJson(dpa)["uri"].asString() == environment.oracle.byUseCase.getValue("RP-SYN-AGE-CHECK").fields["dpa_report_uri"].asString())

        val replay = harness.lookup("RP-SYN-EGOV-LOGIN", "RIGHTS_TS7", "lookup-rights-0001")
        check(replay.statusCode() == 200) {
            "a still-fresh body-bound authorization should be side-effect-free and replayable without replay state"
        }
        val expired = harness.lookup(
            "RP-SYN-EGOV-LOGIN", "RIGHTS_TS7", "lookup-expired-0003",
            issuedAt = environment.clock.now.minusSeconds(PROOF_MAX_LIFETIME_SECONDS),
            expiresAt = environment.clock.now,
        )
        requireCode(expired, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)
        val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", "RP-SYN-EGOV-LOGIN").put("lookup_kind", "RIGHTS_TS7"))
        val denied = harness.exchange("POST", "/v1/lookups/contact", body, mapOf("Content-Type" to "application/json"))
        requireCode(denied, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)

        // Unauthenticated lookup of active, revoked/suspended, and unknown RPs must all return 403 LOOKUP_NOT_AUTHORIZED
        // without pre-auth state enumeration.
        check(harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "lookup-enum-suspend-0001").statusCode() == 200)
        val revokedBody = Jcs.encode(JSON.createObjectNode().put("use_case_id", "RP-SYN-EGOV-LOGIN").put("lookup_kind", "RIGHTS_TS7"))
        val activeBody = Jcs.encode(JSON.createObjectNode().put("use_case_id", "RP-SYN-AGE-CHECK").put("lookup_kind", "DPA_REPORT_TS8"))
        val unknownBody = Jcs.encode(JSON.createObjectNode().put("use_case_id", "RP-SYN-UNKNOWN").put("lookup_kind", "RIGHTS_TS7"))
        val unauthRevoked = harness.exchange("POST", "/v1/lookups/contact", revokedBody, mapOf("Content-Type" to "application/json"))
        val unauthActive = harness.exchange("POST", "/v1/lookups/contact", activeBody, mapOf("Content-Type" to "application/json"))
        val unauthUnknown = harness.exchange("POST", "/v1/lookups/contact", unknownBody, mapOf("Content-Type" to "application/json"))
        requireCode(unauthRevoked, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)
        requireCode(unauthActive, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)
        requireCode(unauthUnknown, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)
        check(unauthRevoked.body().contentEquals(unauthActive.body()) && unauthUnknown.body().contentEquals(unauthActive.body())) {
            "unauthenticated lookup enumerated RP state across active/revoked/unknown"
        }
    }
    println("PROOF separate signed/body-bound/current authorization gates TS7/TS8; exact still-fresh replay is side-effect-free, expiry rejects, and results claim no handoff or delivery")
}

private fun callerControlledRetentionDerivedHttp() {
    val environment = TestEnvironment()
    val marker = "review-common-stable-marker"
    HttpHarness(environment).use { active ->
        HttpHarness(environment).use { idlePeer ->
            val before = requireNotNull(environment.persisted())
            check(PersistedRegistry::class.java.declaredFields.filterNot { it.isSynthetic }.map { it.name }.toSet() ==
                setOf("statuses", "projections")) { "unexpected caller-dependent replay fields exist in registry persistence" }
            check(requireNotNull(environment.persistedAudit()).lifecycleChanges.isEmpty())
            val idleExpired = idlePeer.lookup(
                "RP-SYN-AGE-CHECK", "DPA_REPORT_TS8", "$marker-idle-expired",
                issuedAt = RUN_START.minusSeconds(1), expiresAt = RUN_START,
            )
            requireCode(idleExpired, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)

            (1..512).forEach { index ->
                val response = active.lookup(
                    "RP-SYN-EGOV-LOGIN", "RIGHTS_TS7", "$marker-egov-${index.toString().padStart(4, '0')}",
                )
                check(response.statusCode() == 200) {
                    "caller count changed lookup outcome at request $index: ${response.statusCode()}"
                }
            }
            check(active.lookup("RP-SYN-EGOV-LOGIN", "RIGHTS_TS7", "$marker-egov-0001").statusCode() == 200)
            check(idlePeer.lookup("RP-SYN-AGE-CHECK", "DPA_REPORT_TS8", "$marker-age-after-heavy-rp1").statusCode() == 200)
            check(idlePeer.current().statusCode() == 200) { "RP1 lookup activity poisoned the live RP2-serving instance" }

            val activeExpired = active.lookup(
                "RP-SYN-AGE-CHECK", "DPA_REPORT_TS8", "$marker-active-expired",
                issuedAt = RUN_START.minusSeconds(1), expiresAt = RUN_START,
            )
            requireCode(activeExpired, 403, RefusalCode.LOOKUP_NOT_AUTHORIZED)
            val after = requireNotNull(environment.persisted())
            check(after == before && active.service().diagnosticState() == before && idlePeer.service().diagnosticState() == before &&
                active.service().diagnosticAudit().lifecycleChanges.isEmpty() && idlePeer.service().diagnosticAudit().lifecycleChanges.isEmpty()
            ) {
                "lookup activity changed persisted existence, cardinality, timing or state"
            }
            check((after.projections.flatMap { it.bytes().asIterable() }).toByteArray()
                .toString(StandardCharsets.US_ASCII).contains(marker).not())
        }
    }
    println("PROOF replay persistence is absent by construction: idle and 513-use RPs have identical existence/cardinality/timing state; request 129 and 512 succeed; refusal behavior is unchanged; and a live peer remains healthy with no cross-RP failure propagation")
}

private fun cacheableNoUseGraphHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val before = harness.current()
        val repeated = harness.current()
        check(before.body().contentEquals(repeated.body()))
        check(before.headers().allValues("Set-Cookie").isEmpty())
        val wire = before.body().toString(StandardCharsets.US_ASCII).lowercase()
        listOf("subject_id", "presentation_id", "transaction_id", "credential_payload", "stable_cross_rp").forEach { forbidden ->
            check(forbidden !in wire)
        }
        environment.oracle.records.forEach { expected ->
            val request = boundAdmission(environment, expected.fields)
            check(harness.admit(request).statusCode() == 200)
        }
        check(harness.current().body().contentEquals(before.body())) { "admission changed cacheable projection" }
        check(harness.service().diagnosticState().projections.size == 1)
    }
    println("PROOF repeated cache reads are byte-identical/cookie-free and admission creates no projection event or usage graph")
}

private fun disabledBoundariesNoRoute() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val attempts = listOf(
            "/v1/registration-certificate/issue",
            "/v1/providers",
            "/v1/provider-registry",
            "/v1/catalogue",
            "/v1/catalogue/source-worker",
            "/v1/provider-notifications",
        )
        attempts.forEach { route ->
            listOf("GET", "POST").forEach { method ->
                val response = harness.exchange(method, route, "{}".toByteArray(), mapOf("Authorization" to "Bearer synthetic-authenticated"))
                check(response.statusCode() == 404) { "disabled route was reachable: $method $route -> ${response.statusCode()}" }
            }
        }
        val routes = harness.routeDescription()
        attempts.forEach { check(it !in routes) }
    }
    val root = Path.of(System.getProperty("bgow.repository.root", ".")).resolve("services/rp-registry")
    val compose = Files.readString(root.resolve("compose.yaml"))
    check(Regex("(?m)^  [a-z0-9-]+:$").findAll(compose).map { it.value.trim().removeSuffix(":") }.toList() == listOf("svc-rpreg"))
    val forbiddenRuntimeNames = setOf("Dockerfile.registration-ca", "Dockerfile.provider-registry", "Dockerfile.catalogue", "Dockerfile.provider-notifications")
    Files.walk(root).use { paths -> check(paths.filter(Files::isRegularFile).map { it.fileName.toString() }.noneMatch(forbiddenRuntimeNames::contains)) }
    println("PROOF registration CA/provider registry/catalogue/source-worker/provider notifications have no route, service or image")
}

private fun admissionPolicyHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val login = environment.oracle.byUseCase.getValue("RP-SYN-EGOV-LOGIN").fields
        val age = environment.oracle.byUseCase.getValue("RP-SYN-AGE-CHECK").fields
        val loginRequest = boundAdmission(environment, login)
        val ageRequest = boundAdmission(environment, age)
        val admittedLogin = harness.admit(loginRequest)
        check(admittedLogin.statusCode() == 200)
        val admittedAge = harness.admit(ageRequest)
        check(admittedAge.statusCode() == 200)
        val ageBody = responseJson(admittedAge)
        val registeredAttributes = ageBody["registered_attributes"] as ArrayNode
        val registeredPredicates = ageBody["registered_predicates"] as ArrayNode
        check(registeredAttributes.isEmpty &&
            (0 until registeredPredicates.size()).map { registeredPredicates[it].asString() } ==
            (0 until (age["allowed_attributes"] as ArrayNode).size()).map { (age["allowed_attributes"] as ArrayNode)[it].asString() })

        val excess = loginRequest.deepCopy().also { (it["requested_attributes"] as ArrayNode).add("birth_date") }
        requireCode(harness.admit(excess), 403, RefusalCode.REQUESTED_ATTRIBUTE_NOT_ALLOWED)
        val identity = ageRequest.deepCopy().also { it.put("identity_requested", true) }
        requireCode(harness.admit(identity), 403, RefusalCode.IDENTITY_POLICY_MISMATCH)
        val pseudonym = loginRequest.deepCopy().also { it.put("pseudonym_requested", true) }
        requireCode(harness.admit(pseudonym), 403, RefusalCode.PSEUDONYM_NOT_REGISTERED)
        val rawPredicate = ageRequest.deepCopy().also {
            it.set("requested_predicates", JSON.createArrayNode())
            it.set("requested_attributes", JSON.createArrayNode().add("age_over_18"))
        }
        requireCode(harness.admit(rawPredicate), 403, RefusalCode.RAW_FOR_DERIVED_PROHIBITED)
        val birthDate = ageRequest.deepCopy().also {
            it.set("requested_predicates", JSON.createArrayNode())
            it.set("requested_attributes", JSON.createArrayNode().add("birth_date"))
        }
        requireCode(harness.admit(birthDate), 403, RefusalCode.REQUESTED_ATTRIBUTE_NOT_ALLOWED)
        val wrongPurpose = loginRequest.deepCopy().also { it.put("intended_use", age["intended_use"].asString()) }
        requireCode(harness.admit(wrongPurpose), 403, RefusalCode.WRONG_POLICY)
        val wrongSpki = loginRequest.deepCopy().also { it.put("access_leaf_spki_sha256", "0".repeat(64)) }
        requireCode(harness.admit(wrongSpki), 403, RefusalCode.WRONG_CERTIFICATE_BINDING)
    }
    println("PROOF requested∩registered, RP/purpose/certificate binding, raw-v-derived, identity, pseudonym and excess guards run over HTTP")
}

private fun requestLawfulBasisMarkerRejectedHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val expected = environment.oracle.byUseCase.getValue("RP-SYN-EGOV-LOGIN").fields
        val valid = boundAdmission(environment, expected)
        val success = harness.admit(valid)
        check(success.statusCode() == 200)
        val response = responseJson(success)
        check(response["lawful_basis"].asString() == expected["lawful_basis"].asString())
        check(response["lawful_basis_source"].asString() == expected["lawful_basis_source"].asString())
        val supplied = valid.deepCopy().also {
            it.put("lawful_basis", expected["lawful_basis"].asString())
            it.put("lawful_basis_source", expected["lawful_basis_source"].asString())
        }
        requireCode(harness.admit(supplied), 403, RefusalCode.REQUEST_LAWFUL_BASIS_PROHIBITED)
    }
    println("PROOF even an identical request-supplied lawful-basis marker fails; admitted marker/source come only from signed registry canon")
}

private fun authenticatedFrameworkRefusalsHttp() {
    val environment = TestEnvironment()
    HttpHarness(environment).use { harness ->
        val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", "RP-SYN-EGOV-LOGIN")
            .put("target_status", "SUSPENDED").put("effective_at", environment.clock.now.toString()))
        val auth = mapOf("Authorization" to "Bearer synthetic-authenticated", "Content-Type" to "application/json", "Accept" to "application/json")
        requireCode(harness.exchange("PUT", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", body, auth), 405, RefusalCode.WRONG_METHOD)
        requireCode(harness.exchange("POST", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", body,
            auth + ("Content-Type" to "text/plain")), 403, RefusalCode.WRONG_CONTENT_TYPE)
        requireCode(harness.exchange("POST", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", body,
            auth + ("Accept" to "text/html")), 403, RefusalCode.WRONG_ACCEPT)
        requireCode(harness.exchange("POST", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", "{".toByteArray(), auth), 403, RefusalCode.WRONG_BODY)
        val lookupBody = Jcs.encode(JSON.createObjectNode()
            .put("use_case_id", "RP-SYN-EGOV-LOGIN").put("lookup_kind", "RIGHTS_TS7"))
        val oversizedBody = ByteArray(66_000) { ' '.code.toByte() } + lookupBody
        val oversizedAuthorization = proof(
            environment.keys.lookup,
            "lookup-authority",
            "application/vnd.bg-open-wallet.rp-contact-lookup-authorization.v1+jws",
            JSON.createObjectNode().put("body_sha256", sha256Hex(oversizedBody))
                .put("iat", environment.clock.now.epochSecond)
                .put("exp", environment.clock.now.plusSeconds(PROOF_MAX_LIFETIME_SECONDS).epochSecond)
                .put("jti", "oversized-valid-lookup-0001"),
        )
        requireCode(
            harness.exchange(
                "POST", "/v1/lookups/contact", oversizedBody,
                mapOf(
                    "Content-Type" to "application/json",
                    "Accept" to "application/json",
                    "X-BGOW-Lookup-Authorization" to oversizedAuthorization,
                ),
            ),
            403,
            RefusalCode.WRONG_BODY,
        )
        val currentWrongMethod = harness.exchange("POST", environment.oracle.currentPathTemplate.replace("{run_id}", RUN_ID), null, auth)
        requireCode(currentWrongMethod, 405, RefusalCode.WRONG_METHOD)

        // Malformed JWS headers ({"alg":{},"kid":"k","typ":"t"}) and extreme "exp": Long.MAX_VALUE must return 403 INVALID_APPROVAL, not 500
        val requestId = "malformed-jws-request-0001"
        val idempotencyKey = "malformed-jws-idem-0001"
        val validChecker = proof(
            environment.keys.checker,
            "checker-authority",
            "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
            JSON.createObjectNode().put("role", "CHECKER").put("body_sha256", sha256Hex(body))
                .put("request_id", requestId).put("idempotency_key", idempotencyKey)
                .put("iat", environment.clock.now.epochSecond)
                .put("exp", environment.clock.now.plusSeconds(PROOF_MAX_LIFETIME_SECONDS).epochSecond)
                .put("jti", "checker-valid-jti-0001"),
        )
        val nonStringAlgHeader = Jcs.encode(
            JSON.createObjectNode().set("alg", JSON.createObjectNode()).put("kid", "k").put("typ", "t"),
        )
        val dummyPayload = Jcs.encode(JSON.createObjectNode().put("role", "MAKER"))
        val dummySig = ByteArray(64).also { it[31] = 1; it[63] = 1 }
        val nonStringAlgApproval = "${B64.encodeToString(nonStringAlgHeader)}.${B64.encodeToString(dummyPayload)}.${B64.encodeToString(dummySig)}"
        val lifecycleHeaders = auth + mapOf(
            "X-Request-ID" to requestId,
            "Idempotency-Key" to idempotencyKey,
            "X-BGOW-Checker-Approval" to validChecker,
        )
        requireCode(
            harness.exchange(
                "POST", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", body,
                lifecycleHeaders + ("X-BGOW-Maker-Approval" to nonStringAlgApproval),
            ),
            403,
            RefusalCode.INVALID_APPROVAL,
        )

        val extremeExpApproval = proof(
            environment.keys.maker,
            "maker-authority",
            "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
            JSON.createObjectNode().put("role", "MAKER").put("body_sha256", sha256Hex(body))
                .put("request_id", requestId).put("idempotency_key", idempotencyKey)
                .put("iat", Long.MAX_VALUE - 1)
                .put("exp", Long.MAX_VALUE)
                .put("jti", "extreme-exp-maker-jti-0001"),
        )
        requireCode(
            harness.exchange(
                "POST", "/v1/admin/lifecycle/RP-SYN-EGOV-LOGIN", body,
                lifecycleHeaders + ("X-BGOW-Maker-Approval" to extremeExpApproval),
            ),
            403,
            RefusalCode.INVALID_APPROVAL,
        )
    }
    println("PROOF authenticated wrong-method/media/accept/malformed/oversize cases reach SVC-RPREG attribution, not an unattributed framework refusal")
}

private fun internalFailureIsNotRefusalHttp() {
    val persistence = FailNextPersistence()
    val environment = TestEnvironment(registryPersistence = persistence)
    HttpHarness(environment).use { harness ->
        persistence.failNext = true
        val failed = harness.lifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "persistence-fail-0001")
        check(failed.statusCode() == 500)
        val body = responseJson(failed)
        check(body["code"].asString() == "INTERNAL_FAILURE")
        check(body["attributed_to"].asString() == "UNATTRIBUTED_INTERNAL")
        check(environment.persisted()!!.projections.size == 1) { "registry advanced despite injected registry-store failure" }
        check(environment.persistedAudit()!!.lifecycleChanges.size == 1) {
            "failure injection did not occur between the protected audit and registry stores"
        }
        check(environment.commitJournal.loadIntent(environment.namespace) != null) { "write-ahead intent was not durable" }
        // The live instance is not permanently latched: the next access rolls the durable intent
        // forward, re-verifies the complete chain and serves the committed successor.
        val current = harness.current()
        check(current.statusCode() == 200 && decodeCompact(current.body()).second["sequence"].asLong() == 1L)
        check(statusFromCurrent(current.body(), "RP-SYN-EGOV-LOGIN") == "SUSPENDED")
        check(harness.exchange("GET", "/readyz").statusCode() == 200)
    }
    check(environment.persisted()!!.projections.size == 2 && environment.persistedAudit()!!.lifecycleChanges.size == 1)
    check(environment.commitJournal.loadIntent(environment.namespace) == null)
    HttpHarness(environment).use { restarted ->
        check(decodeCompact(restarted.current().body()).second["sequence"].asLong() == 1L)
    }
    println("PROOF registry-store failure after protected-audit append is HTTP 500 (not a refusal); the write-ahead intent rolls forward on the next access and on restart, so no cross-store partial write survives")
}

private fun crossStoreCrashRecovery() {
    val directory = Files.createTempDirectory("rpreg-crash-recovery")
    try {
        val registryPath = directory.resolve("registry.json")
        val auditPath = directory.resolve("audit.json")
        val intentPath = directory.resolve("registry.json.commit-intent")
        val base = TestEnvironment()
        fun fileEnvironment(registry: RegistryPersistence = FileRegistryPersistence(registryPath)) = base.copy(
            registryPersistence = registry,
            auditStore = FileProtectedSecurityAuditStore(auditPath),
            commitJournal = FileRegistryCommitJournal(intentPath),
        )

        // 1. Crash during genesis: empty protected audit exists, registry was never written.
        val genesisCrash = CrashingRegistryPersistence(FileRegistryPersistence(registryPath)).also { it.crash = true }
        check(runCatching { HttpHarness(fileEnvironment(genesisCrash)).close() }.isFailure)
        check(Files.exists(auditPath) && !Files.exists(registryPath) && Files.exists(intentPath))
        HttpHarness(fileEnvironment()).use { restarted ->
            check(decodeCompact(restarted.current().body()).second["sequence"].asLong() == 0L)
        }
        check(Files.exists(registryPath) && !Files.exists(intentPath)) { "genesis intent was not rolled forward" }

        // 1b. Registry state lost after a completed genesis (empty audit, no pending intent) must not be
        // silently re-signed as a second, forked genesis.
        val lostRegistry = directory.resolve("lost-registry.json")
        val lostEnvironment = base.copy(
            registryPersistence = FileRegistryPersistence(lostRegistry),
            auditStore = FileProtectedSecurityAuditStore(directory.resolve("lost-audit.json")),
            commitJournal = FileRegistryCommitJournal(directory.resolve("lost-registry.json.commit-intent")),
        )
        HttpHarness(lostEnvironment).close()
        check(Files.exists(lostRegistry) && lostEnvironment.persistedAudit()?.lifecycleChanges?.isEmpty() == true)
        Files.delete(lostRegistry)
        val forkRefusal = runCatching { HttpHarness(lostEnvironment).close() }.exceptionOrNull()
            ?: error("lost registry state was re-signed as a forked genesis")
        check(generateSequence(forkRefusal as Throwable?) { it.cause }
            .filterIsInstance<RegistryRefusal>().any { it.code == RefusalCode.RECOVERY_CHAIN_INVALID })
        check(!Files.exists(lostRegistry))

        // 2. Crash between the protected-audit append and the registry write of a lifecycle change.
        val crashing = CrashingRegistryPersistence(FileRegistryPersistence(registryPath))
        lateinit var prepared: PreparedLifecycle
        HttpHarness(fileEnvironment(crashing)).use { dying ->
            prepared = dying.prepareLifecycle("RP-SYN-EGOV-LOGIN", "SUSPENDED", "crash-recovery-0001")
            crashing.crash = true
            check(dying.sendLifecycle(prepared).statusCode() == 500)
            // An unreconcilable failure is exposed on readiness instead of hidden behind a latch.
            val notReady = dying.exchange("GET", "/readyz")
            check(notReady.statusCode() == 503 && responseJson(notReady)["code"].asString() == "RECOVERY_CHAIN_INVALID")
        }
        val files = fileEnvironment()
        check(files.persisted()!!.projections.size == 1 && files.persistedAudit()!!.lifecycleChanges.size == 1)
        check(Files.exists(intentPath))
        HttpHarness(files).use { restarted ->
            val current = restarted.current()
            check(current.statusCode() == 200 && decodeCompact(current.body()).second["sequence"].asLong() == 1L)
            check(statusFromCurrent(current.body(), "RP-SYN-EGOV-LOGIN") == "SUSPENDED")
            val retry = restarted.sendLifecycle(prepared)
            check(retry.statusCode() == 200 && responseJson(retry)["sequence"].asLong() == 1L) {
                "idempotent retry after crash recovery did not return the rolled-forward commit"
            }
            check(restarted.exchange("GET", "/readyz").statusCode() == 200)
        }
        check(!Files.exists(intentPath) && files.persisted()!!.projections.size == 2)

        // 3. A genuine split (registry holds the intent, protected audit moved on without it) fails closed.
        val stored = requireNotNull(files.persisted())
        val audit = requireNotNull(files.persistedAudit())
        val forged = audit.lifecycleChanges.single().copy(auditEvidenceDigest = "0".repeat(64))
        val split = PendingRegistryCommit(
            1, sha256Hex(stored.projections[0].bytes()), stored.statuses, stored.projections[1], 0, forged,
        )
        check(FileRegistryCommitJournal(intentPath).beginIntent(files.namespace, split))
        val failure = runCatching { HttpHarness(fileEnvironment()).close() }.exceptionOrNull()
            ?: error("cross-store split recovered as a valid registry")
        check(generateSequence(failure as Throwable?) { it.cause }
            .filterIsInstance<RegistryRefusal>().any { it.code == RefusalCode.RECOVERY_CHAIN_INVALID })
        check(FileRegistryCommitJournal(intentPath).clearIntent(files.namespace, split))
    } finally {
        Files.walk(directory).use { paths -> paths.sorted(java.util.Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
    println("PROOF crash after protected-audit append (genesis and lifecycle) rolls forward from the fsynced write-ahead intent on restart, readiness exposes an unreconciled failure, lost post-genesis registry state refuses a forked genesis, and a genuine cross-store split fails closed")
}

private fun obligationMapCompleteness() {
    val root = Path.of(System.getProperty("bgow.repository.root", "."))
    val rows = Files.readAllLines(root.resolve("services/rp-registry/verification-obligations.tsv")).drop(1).filter(String::isNotBlank)
    check(rows.isNotEmpty() && rows.all { row -> row.split('\t').size == 2 })
    val mappedTests = rows.map { it.substringAfter('\t') }.toSet()
    check(mappedTests == TESTS.keys)
    val required = setOf(
        "AC1_CANONICAL_TWO_RPS", "AC1_LIFECYCLE", "AC2_SIGNED_CHAIN", "AC2_HEARTBEAT_RECOVERY",
        "AC3_ACCESS_LEAF_SPKI", "AC3_AUTHORIZED_TS7_TS8", "AC3_NO_USAGE_GRAPH", "AC4_DISABLED_NO_ROUTE",
        "AC5_REQUESTED_INTERSECTION", "AC5_SEPARATE_LAWFUL_BASIS", "FRAMEWORK_ATTRIBUTION",
        "FAULT_PREMISES_BEFORE_COMMIT", "FAULT_INDEPENDENT_ORACLE", "FAULT_CANON_BINDING",
        "FAULT_SINGLE_CONTRACT_IMPLEMENTATION", "FAULT_ROUTE_BYPASS", "FAULT_BYTE_ARRAY_COPY", "FAULT_ATTRIBUTED_FAILURE",
        "FAULT_REPLAY_STATE_UNLINKABLE", "FAULT_CHAIN_TIME_MONOTONIC", "FAULT_INTERNAL_FAILURE_CLASSIFICATION",
        "FAULT_CANONICAL_CHAIN_RULES", "FAULT_IDEMPOTENCY_RETENTION", "FAULT_PUBLICATION_COMPARE_AND_SWAP",
        "FAULT_RETRIEVAL_RESTRICTIONS", "FAULT_LIFECYCLE_IDEMPOTENCY_AUDIT",
        "FAULT_PROTECTED_AUDIT_UNLINKABLE", "FAULT_POST_AUTHENTICATION_STATE_ORDERING",
        "AC67_PRODUCTION_BEAN_CLOSURE",
        "AC67_PRODUCTION_ENTRYPOINT", "AUDIT_COUNTERPART_RESPONSE_BOUNDS", "AUDIT_JCS_EDGE_CASES", "AC102_FULL_LIFECYCLE", "AC102_FULL_APPROVALS", "AC117_AC119_FULL_ACTOR_ISOLATION",
    )
    check(rows.map { it.substringBefore('\t') }.toSet() == required)
    val source = Files.readString(root.resolve("services/rp-registry/src/test/kotlin/bg/openwallet/rpreg/RpRegistryTest.kt"))
    listOf("getOr" + "Else", "getOr" + "Default", "recover" + "Catching").forEach { forbidden ->
        check(forbidden !in source) { "named failure is discarded through $forbidden" }
    }
    println("PROOF every acceptance/defect obligation maps to an existing named regression and no named failure is discarded")
}

private fun boundAdmission(environment: TestEnvironment, expected: ObjectNode): ObjectNode {
    val useCaseId = expected["use_case_id"].asString()
    return baseAdmission(expected).put("access_leaf_spki_sha256", environment.access.single { it.useCaseId == useCaseId }.reference.leafSpkiSha256)
}

private fun verifyProjectionIndependently(environment: TestEnvironment, compact: ByteArray, sequence: Long, previous: ByteArray?) {
    val text = compact.toString(StandardCharsets.US_ASCII)
    val segments = text.split('.')
    check(segments.size == 3)
    val headerBytes = decodeB64(segments[0])
    val payloadBytes = decodeB64(segments[1])
    val signatureBytes = decodeB64(segments[2])
    val header = JSON.readTree(headerBytes) as ObjectNode
    val payload = JSON.readTree(payloadBytes) as ObjectNode
    check(header.propertyNames().toList() == environment.oracle.jwsHeaderFields)
    check(header["alg"].asString() == environment.oracle.jwsAlgorithm)
    check(header["typ"].asString() == environment.oracle.projectionTyp)
    check(header["kid"].asString() == environment.signer.keyVersionId)
    check(headerBytes.contentEquals(Jcs.encode(header)) && payloadBytes.contentEquals(Jcs.encode(payload)))
    check(signatureBytes.size == 64 && !highS(signatureBytes))
    val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
    verifier.initVerify(environment.signer.publicKey())
    verifier.update("${segments[0]}.${segments[1]}".toByteArray(StandardCharsets.US_ASCII))
    check(verifier.verify(signatureBytes))
    check(payload.propertyNames().toSet() == environment.oracle.projectionPayloadFields.toSet())
    check(payload["profile_id"].asString() == environment.oracle.profileId && payload["run_id"].asString() == RUN_ID)
    check(payload["sequence"].asLong() == sequence)
    val issued = Instant.parse(payload["issued_at"].asString())
    val expires = Instant.parse(payload["expires_at"].asString())
    check(expires == issued.plus(Duration.ofHours(environment.oracle.signedValidityHours)))
    check(payload["previous_digest"].asString() == (previous?.let(::sha256Hex) ?: environment.oracle.emptyChainValue))
    check(payload["payload_digest"].asString() == sha256Hex(Jcs.encode(payload["payload"])))
}

private fun statusFromCurrent(compact: ByteArray, useCaseId: String): String {
    val (_, envelope) = decodeCompact(compact)
    val records = envelope["payload"]["records"] as ArrayNode
    return records.first { it["use_case_id"].asString() == useCaseId }["status"].asString()
}

private fun awaitCurrentSequence(harness: HttpHarness, expected: Long): ByteArray {
    val deadline = System.nanoTime() + Duration.ofSeconds(4).toNanos()
    while (System.nanoTime() < deadline) {
        val current = harness.current().body()
        if (decodeCompact(current).second["sequence"].asLong() == expected) return current
        Thread.sleep(25)
    }
    error("timed out waiting for projection sequence $expected")
}

private class FixedRegistryPersistence(
    private val state: PersistedRegistry,
) : RegistryPersistence {
    override fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry = state
    override fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean = error("corrupt recovery must not write")
}

private class FixedAuditStore(private val audit: PersistedSecurityAudit) : ProtectedSecurityAuditStore {
    override fun loadAudit(namespace: ProjectionNamespace): PersistedSecurityAudit = audit
    override fun compareAndSwapAudit(
        namespace: ProjectionNamespace,
        expectedAudit: PersistedSecurityAudit?,
        nextAudit: PersistedSecurityAudit,
    ): Boolean = error("corrupt recovery must not write")
}

private fun TestEnvironment.withFixedPersistence(
    state: PersistedRegistry,
    audit: PersistedSecurityAudit,
): TestEnvironment = copy(
    registryPersistence = FixedRegistryPersistence(state),
    auditStore = FixedAuditStore(audit),
    commitJournal = InMemoryRegistryCommitJournal(),
)

private infix fun Byte.xor(value: Int): Byte = (toInt() xor value).toByte()
