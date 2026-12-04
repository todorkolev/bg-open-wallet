package bg.openwallet.statusservice

import bg.openwallet.attestationprovider.HttpStatusLifecycleCounterpart
import bg.openwallet.attestationprovider.RetirementCommand
import bg.openwallet.attestationprovider.StatusAssociation
import bg.openwallet.attestationprovider.UpstreamStatus
import bg.openwallet.attestationprovider.issueProofOfAgeWithHttpStatusAtSubsecond

import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RouterFunctions
import reactor.core.publisher.Mono
import reactor.netty.http.server.HttpServer
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

private data class CoverResponse(private val status: Int, private val bytes: ByteArray, private val fields: Map<String, List<String>>) {
    fun statusCode() = status
    fun body() = bytes
    fun headers(): java.net.http.HttpHeaders = java.net.http.HttpHeaders.of(fields) { _, _ -> true }
}

private fun postCover(
    port: Int,
    runId: String,
    fields: Map<String, String>,
    body: ByteArray,
    chunked: Boolean = false,
    uploadPauseMillis: Long = 0,
    method: String = "POST",
    rawOrderedHeaders: List<Pair<String, String>>? = null,
): CoverResponse =
    java.net.Socket("127.0.0.1", port).use { socket ->
        socket.soTimeout = 7_000
        val canonicalOrder = listOf(
            "Authorization", "DPoP", "Content-Type", "Content-Encoding", "Accept-Encoding", "Cache-Control",
        )
        val request = buildString {
            append("$method /proof-of-age/v1/$runId/prior-generation-retirements HTTP/1.1\r\nHost: status.bg-open-wallet.test\r\n")
            if (rawOrderedHeaders != null) {
                rawOrderedHeaders.forEach { (name, value) -> append("$name: $value\r\n") }
            } else {
                for (name in listOf("Authorization", "DPoP", "Content-Type", "Content-Encoding", "Accept-Encoding")) {
                    fields[name]?.let { append("$name: $it\r\n") }
                }
                if (chunked) append("Transfer-Encoding: chunked\r\n") else append("Content-Length: ${body.size}\r\n")
                fields["Cache-Control"]?.let { append("Cache-Control: $it\r\n") }
                fields.forEach { (name, value) ->
                    if (name !in canonicalOrder) append("$name: $value\r\n")
                }
            }
            append("\r\n")
        }
        socket.getOutputStream().apply {
            write(ascii(request))
            if (chunked) write(ascii("${body.size.toString(16)}\r\n"))
            if (uploadPauseMillis > 0) {
                write(body, 0, body.size - 1)
                flush()
                Thread.sleep(uploadPauseMillis)
                write(body.last().toInt())
            } else {
                write(body)
            }
            if (chunked) write(ascii("\r\n0\r\n\r\n"))
            flush()
        }
        val input = socket.getInputStream().buffered()
        fun line(): String {
            val bytes = java.io.ByteArrayOutputStream()
            while (true) {
                val byte = input.read()
                if (byte < 0) throw java.io.EOFException("Cover exchange aborted")
                if (byte == '\n'.code) return bytes.toString(Charsets.US_ASCII).trimEnd('\r')
                bytes.write(byte)
            }
        }
        val status = line().split(' ')[1].toInt()
        val headers = generateSequence(::line).takeWhile(String::isNotEmpty).associate {
            it.substringBefore(':').lowercase() to listOf(it.substringAfter(':').trim())
        }
        CoverResponse(status, input.readNBytes(headers["content-length"]?.single()?.toInt() ?: 0), headers)
    }

internal fun poaLifecycleHttpProof(
    database: DatabaseClient,
    transactions: TransactionalOperator,
    repository: R2dbcStatusRepository,
) {
    val clock = MutableClock(Instant.parse("2026-08-31T12:00:00Z").plusNanos(123_456_789))
    val now = clock.instant()
    val runId = newAssociationId()
    val issuer = "https://status.bg-open-wallet.test"
    val uri = "$issuer/poa/v1/$runId/list-1"
    val wiaUri = "$issuer/wia/v1/$runId/list-1"
    val kaUri = "$issuer/ka/v1/$runId/list-1"
    val signer = TestSigner("poa-status-signer")
    val validUntil = now.truncatedTo(ChronoUnit.SECONDS).plus(41, ChronoUnit.DAYS)
    val plannedTeardown = validUntil.plusSeconds(60)
    val statusExp = plannedTeardown.plus(Duration.ofDays(31))
    val profile = "synthetic-proof-of-age-mdoc-v1"
    val bearer = "test-status-workload-token"
    val wiaDigest = "ab".repeat(32)
    database.sql("""CREATE TABLE wp_issuance_process(wia_digest text, wia_status_uri text,
        wia_status_index integer, wia_status_expires_at text)""").fetch().rowsUpdated().block()
    database.sql("CREATE TABLE wp_unit(unit_handle text PRIMARY KEY, state text NOT NULL)").fetch().rowsUpdated().block()
    database.sql("""CREATE TABLE wp_mobile_wia_status(wia_digest text, unit_handle text, wia_status_uri text,
        wia_status_index integer, wia_status_expires_at text)""").fetch().rowsUpdated().block()
    database.sql("INSERT INTO wp_issuance_process VALUES(:digest,:uri,1,:expiry)")
        .bind("digest", wiaDigest).bind("uri", wiaUri).bind("expiry", statusExp.toString()).fetch().rowsUpdated().block()
    val seal = PrivateOperationSeal.inMemoryForTest()
    val inputs = StatusRuntimeInputs(profile, runId, now.minusSeconds(1), plannedTeardown, listOf(signer),
        TestAuthority(), InMemorySnapshotPersistence(), InMemoryPublishedObjectStore(), PairSnapshotHeartbeatPublisher {},
        UpstreamStatusReader { UpstreamState.VALID }, clock, poaLifecycleSigner = signer, issuer = issuer)
    val crossTeardownOnSign = java.util.concurrent.atomic.AtomicBoolean(false)
    val lifecycleSigner = object : ProjectionSigner by signer {
        override fun signP1363(signingInput: ByteArray): ByteArray = signer.signP1363(signingInput).also {
            if (crossTeardownOnSign.getAndSet(false)) {
                clock.advanceSeconds(java.time.Duration.between(clock.instant(), inputs.plannedTeardown).seconds + 1)
            }
        }
    }
    val lifecycle = PoaInternalLifecycle(inputs, StatusStateStore(repository, seal), repository, database, transactions, database, lifecycleSigner, seal)
    val publicHttp = PoaPublicHttp(inputs, repository, database, transactions, seal, releaseDelay = Duration.ZERO)
    val routes = poaLifecycleRouter(PoaLifecycleHttp(bearer, lifecycle)).andOther(poaPublicRouter(publicHttp))
    val server = installStatusH2HeaderOrderRecorder(HttpServer.create().host("127.0.0.1").port(0))
        .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(routes))).bindNow()
    try {
        HttpClient.newHttpClient().use { client ->
            fun send(path: String, value: ObjectNode, authorization: String? = "Bearer $bearer"): HttpResponse<ByteArray> {
                val request = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.port()}$POA_LIFECYCLE_PATH/$path"))
                    .header("Content-Type", "application/json").header("Accept", "application/json")
                authorization?.let { request.header("Authorization", it) }
                return client.send(request.POST(HttpRequest.BodyPublishers.ofByteArray(Jcs.encode(value))).build(),
                    HttpResponse.BodyHandlers.ofByteArray())
            }
            fun post(path: String, node: ObjectNode): ObjectNode {
                val result = send(path, node)
                check(result.statusCode() == 200) { "$path returned ${result.statusCode()} ${String(result.body())}" }
                return JSON.readTree(result.body()) as ObjectNode
            }
            fun requireEvidence(body: ObjectNode, field: String) {
                val signature = decodeB64(body["signature"].asString())
                val digest = body[field].asString()
                check(digest.matches(Regex("[a-f0-9]{64}")) && !highS(signature))
                check(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                    initVerify(signer.keyPair.public)
                    update(ascii(digest))
                    verify(signature)
                })
            }
            fun getPoaList(listRunId: String, listNumber: Int): HttpResponse<ByteArray> =
                client.send(
                    HttpRequest.newBuilder(URI("http://127.0.0.1:${server.port()}/poa/v1/$listRunId/list-$listNumber"))
                        .header("Accept", "application/statuslist+jwt").GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray(),
                )
            fun decodePoaListBits(response: HttpResponse<ByteArray>, expectedUri: String): IntArray {
                check(response.statusCode() == 200) { "GET $expectedUri returned ${response.statusCode()}" }
                check(response.headers().firstValue("content-type").orElse("").startsWith("application/statuslist+jwt"))
                val payload = CompactJwsCodec(signer).verify(
                    response.body(), "statuslist+jwt",
                    setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"),
                    statusHeader = true,
                )
                check(payload["sub"].asString() == expectedUri && payload["run_id"].asString() == runId)
                check(payload["exp"].asLong() - payload["iat"].asLong() == STATUS_EXPIRY_SECONDS) {
                    "regular PoA status JWT must have exact exp=iat+2678400, got ${payload["exp"].asLong() - payload["iat"].asLong()}"
                }
                val statusList = payload["status_list"]
                return decodeStatusList(statusList["bits"].asInt(), statusList["lst"].asString())
            }
            fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            fun fixed32(value: java.math.BigInteger): ByteArray {
                val raw = value.toByteArray()
                return when {
                    raw.size == 32 -> raw
                    raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
                    else -> ByteArray(32 - raw.size) + raw
                }
            }
            fun jwkNode(key: ECPublicKey): ObjectNode = JSON.createObjectNode()
                .put("crv", "P-256").put("kty", "EC")
                .put("x", B64.encodeToString(fixed32(key.w.affineX)))
                .put("y", B64.encodeToString(fixed32(key.w.affineY)))
            fun jkt(key: ECPublicKey): String = B64.encodeToString(sha256(Jcs.encode(jwkNode(key))))
            fun signDpop(keyPair: KeyPair, receipt: String, htu: String, jti: String, iat: Long): String {
                val header = JSON.createObjectNode().put("alg", "ES256")
                    .set("jwk", jwkNode(keyPair.public as ECPublicKey)).put("typ", "dpop+jwt")
                val payload = JSON.createObjectNode()
                    .put("ath", B64.encodeToString(sha256(ascii(receipt))))
                    .put("htm", "POST").put("htu", htu).put("iat", iat).put("jti", jti)
                val left = B64.encodeToString(Jcs.encode(header))
                val right = B64.encodeToString(Jcs.encode(payload))
                val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                    initSign(keyPair.private)
                    update(ascii("$left.$right"))
                    sign()
                }
                return "$left.$right.${B64.encodeToString(sig)}"
            }
            fun postWalletRetirement(
                pathRunId: String,
                receipt: String?,
                dpop: String?,
                paddedBody: ByteArray,
                port: Int = server.port(),
            ): CoverResponse = postCover(port, pathRunId, buildMap {
                put("Content-Type", POA_RETIREMENT_REQUEST_CONTENT_TYPE)
                put("Content-Encoding", "bgow-pad-v1")
                put("Accept-Encoding", "bgow-pad-v1")
                put("Cache-Control", "no-store")
                receipt?.let { put("Authorization", "DPoP $it") }
                dpop?.let { put("DPoP", it) }
            }, paddedBody)

            // Unknown PoA list / run must return 404 before any allocation.
            check(getPoaList(runId, 1).statusCode() == 404)
            check(getPoaList("unknown-run", 1).statusCode() == 404)

            val actualClient = HttpStatusLifecycleCounterpart(
                URI("http://127.0.0.1:${server.port()}$POA_LIFECYCLE_PATH"), bearer, client,
            )
            val wiaInput = JSON.createObjectNode().put("run_id", runId).put("wia_sha256", wiaDigest)
            check(send("wia-status", wiaInput, null).statusCode() == 401)
            check(send("wia-status", wiaInput, "Bearer wrong").statusCode() == 401)
            check(send("wia-status", wiaInput.deepCopy().put("unexpected", true)).statusCode() == 400)
            val wia = actualClient.resolveWiaStatus(runId, wiaDigest)
            check(wia == UpstreamStatus(wiaUri, 1, statusExp))
            val id = newAssociationId()
            val allocation = JSON.createObjectNode().put("run_id", runId).put("association_id", id)
                .put("count", 30).put("valid_until", validUntil.epochSecond)
            val lookup = JSON.createObjectNode().put("run_id", runId).put("association_id", id)
            check(send("allocations/lookup", lookup, null).statusCode() == 401)
            check(actualClient.findAllocationValidity(runId, id) == null)
            val actualRefs = actualClient.allocate(runId, id, 30, validUntil)
            check(actualClient.findAllocationValidity(runId, id) == validUntil)
            check(actualRefs.size == 30 && actualRefs.all { it.uri == uri } &&
                actualRefs == actualClient.allocate(runId, id, 30, validUntil))
            val refs = post("allocate", allocation)["references"]
            val association = JSON.createObjectNode().put("profile_id", profile).put("association_id", id).put("run_id", runId)
                .put("created_at", now.epochSecond).put("expires_at", validUntil.epochSecond)
                .put("wia_status_uri", wiaUri).put("wia_status_index", 1).put("wia_status_exp", statusExp.epochSecond)
                .put("ka_status_uri", kaUri).put("ka_status_index", 2).put("ka_status_exp", statusExp.epochSecond)
                .set("proof_of_age_status_references", refs)
            // R23 #14: Arbitrary non-horizon WIA/KA status_exp must be rejected.
            for (badExp in listOf(validUntil.epochSecond, statusExp.minusSeconds(1).epochSecond, statusExp.plusSeconds(1).epochSecond)) {
                check(send("associations/prepare", JSON.createObjectNode().set("association", association.deepCopy().put("wia_status_exp", badExp))).statusCode() == 400)
                check(send("associations/prepare", JSON.createObjectNode().set("association", association.deepCopy().put("ka_status_exp", badExp))).statusCode() == 400)
            }
            val prepare = JSON.createObjectNode().set("association", association)
            val actualAssociation = StatusAssociation(profile, runId, id, wia, UpstreamStatus(kaUri, 2, statusExp),
                actualRefs, now, validUntil)
            val receipt = actualClient.prepareAssociation(actualAssociation, null)
            check(receipt == "NONE")
            val committed = actualClient.commitAssociation(actualAssociation, null, receipt)
            check(committed.retirementAuthorizationReceipt == receipt)
            requireEvidence(post("associations/commit", prepare.put("retirement_authorization_receipt", receipt)), "commit_digest")
            check(repository.loadAssociation(id)?.poa?.size == 30)

            // Finding 5: GET /poa/v1/{runId}/list-1 serves a verifiable signed Token Status List with all 30 indices VALID (0).
            val bitsBeforeRetire = decodePoaListBits(getPoaList(runId, 1), uri)
            check(actualRefs.all { bitsBeforeRetire[it.index] == 0 }) { "newly allocated PoA indices must be VALID (0)" }
            check(bitsBeforeRetire.count { it == 1 } == STATUS_DECOY_COUNT) { "only 4096 decoys should be INVALID before retirement" }
            check(getPoaList(runId, 99).statusCode() == 404)

            // Finding 10: Prepare gen 2 (daily renewal with prior=gen 1) at 12:00:00, advance clock to 12:00:03, commit at 12:00:03.
            // The committed daily retirement receipt's `iat` MUST equal commit time (12:00:03), NOT prepare time (12:00:00)!
            val familyKey = ecKeyPair()
            val familyJkt = jkt(familyKey.public as ECPublicKey)
            val gen2Id = newAssociationId()
            val gen2Refs = actualClient.allocate(runId, gen2Id, 30, validUntil)
            val gen2RefsJson = post("allocate", JSON.createObjectNode().put("run_id", runId).put("association_id", gen2Id)
                .put("count", 30).put("valid_until", validUntil.epochSecond))["references"]
            val gen2Assoc = JSON.createObjectNode().put("profile_id", profile).put("association_id", gen2Id).put("run_id", runId)
                .put("created_at", now.epochSecond).put("expires_at", validUntil.epochSecond)
                .put("wia_status_uri", wiaUri).put("wia_status_index", 1).put("wia_status_exp", statusExp.epochSecond)
                .put("ka_status_uri", kaUri).put("ka_status_index", 2).put("ka_status_exp", statusExp.epochSecond)
                .set("proof_of_age_status_references", gen2RefsJson)
            val priorNode = JSON.createObjectNode().put("run_id", runId).put("generation_id", 1).set("references", refs)
            val bindingNode = JSON.createObjectNode().put("family_dpop_jkt", familyJkt).put("successor_generation_id", 2)
            val gen2PrepareReq = JSON.createObjectNode().set("association", gen2Assoc)
                .set("prior", priorNode).set("retirement_binding", bindingNode)
            val beforeSign = clock.instant()
            crossTeardownOnSign.set(true)
            val latePrepare = send("associations/prepare", gen2PrepareReq)
            check(latePrepare.statusCode() == 503 && JSON.readTree(latePrepare.body())["error"].asString() == "TEARDOWN_SEALED")
            check(database.sql(
                "SELECT 1 FROM poa_lifecycle_reservation WHERE association_id=:id AND retirement_receipt IS NULL AND preparation_sha256 IS NULL",
            ).bind("id", gen2Id).fetch().one().block() != null)
            clock.advanceSeconds(java.time.Duration.between(clock.instant(), beforeSign).seconds)
            val prepareTime = Instant.ofEpochSecond(clock.instant().epochSecond)
            val preparedReceipt = post("associations/prepare", gen2PrepareReq)["retirement_authorization_receipt"].asString()
            check(preparedReceipt != "NONE")

            clock.advanceSeconds(3)
            val commitTime = Instant.ofEpochSecond(clock.instant().epochSecond)
            check(commitTime == prepareTime.plusSeconds(3))
            val gen2CommitResp = post("associations/commit", gen2PrepareReq.deepCopy().put("retirement_authorization_receipt", preparedReceipt))
            requireEvidence(gen2CommitResp, "commit_digest")
            check(gen2CommitResp["committed_at"].asLong() == commitTime.epochSecond)
            val committedReceipt = gen2CommitResp["retirement_authorization_receipt"].asString()
            val receiptClaims = CompactJwsCodec(signer).verify(
                ascii(committedReceipt), POA_RETIREMENT_RECEIPT_TYP,
                setOf(
                    "iss", "aud", "iat", "exp", "jti", "domain", "profile_id", "run_id", "family_dpop_jkt",
                    "successor_batch_association_id", "successor_generation_id", "predecessor_generation_id",
                    "ordered_30_predecessor_status_references", "target_status",
                ),
                statusHeader = false,
            )
            check(receiptClaims["iat"].asLong() == commitTime.epochSecond) {
                "daily retirement receipt iat must equal association commit time (${commitTime.epochSecond}), got ${receiptClaims["iat"].asLong()}"
            }
            // Idempotent commit retry 2s later returns exact same committed receipt and committed_at.
            clock.advanceSeconds(2)
            val gen2CommitRetry = post("associations/commit", gen2PrepareReq.deepCopy().put("retirement_authorization_receipt", preparedReceipt))
            check(gen2CommitRetry["retirement_authorization_receipt"].asString() == committedReceipt &&
                gen2CommitRetry["committed_at"].asLong() == commitTime.epochSecond)

            // Finding 4: Public wallet retirement route POST /proof-of-age/v1/{runId}/prior-generation-retirements (NO internal bearer token).
            val ordered30 = JSON.createArrayNode().also { arr ->
                actualRefs.forEach { ref ->
                    arr.add(JSON.createObjectNode().put("credential_ordinal", ref.ordinal)
                        .put("list_uri", ref.uri).put("status_index", ref.index))
                }
            }
            val walletRetireInner = Jcs.encode(
                JSON.createObjectNode().put("profile_id", profile).put("run_id", runId)
                    .put("generation_id", 1).put("target_status", "INVALID")
                    .set("ordered_30_status_references", ordered30),
            )
            val walletRetireBody = PoaBgowPad.encode(walletRetireInner, POA_RETIREMENT_PADDED_BYTES, SecureRandom())
            val retireEndpoint = "$issuer/proof-of-age/v1/$runId/prior-generation-retirements"
            val nowSec = clock.instant().epochSecond

            // Wrong DPoP key -> 401
            val wrongKey = ecKeyPair()
            check(postWalletRetirement(runId, committedReceipt, signDpop(wrongKey, committedReceipt, retireEndpoint, newAssociationId(), nowSec), walletRetireBody).statusCode() == 401)
            // Forged receipt -> 401
            val forgedReceipt = committedReceipt.dropLast(4) + if (committedReceipt.endsWith("AAAA")) "BBBB" else "AAAA"
            check(postWalletRetirement(runId, forgedReceipt, signDpop(familyKey, forgedReceipt, retireEndpoint, newAssociationId(), nowSec), walletRetireBody).statusCode() == 401)
            // Wrong ath -> 401
            check(postWalletRetirement(runId, committedReceipt, signDpop(familyKey, "wrong-receipt", retireEndpoint, newAssociationId(), nowSec), walletRetireBody).statusCode() == 401)
            // Finding 10: Non-16-octet or non-canonical base64url DPoP jti -> 401
            for (badJti in listOf(
                "",
                "short-jti",
                "dpop-jti-not-16-octets-at-all",
                B64.encodeToString(ByteArray(15) { 7 }),
                B64.encodeToString(ByteArray(17) { 7 }),
                B64.encodeToString(ByteArray(16) { 7 }) + "==",
                "AAAAAAAAAAAAAAAAAAAAAB", // 22 chars with non-zero trailing bits (non-canonical base64url for 16 octets)
            )) {
                check(postWalletRetirement(runId, committedReceipt, signDpop(familyKey, committedReceipt, retireEndpoint, badJti, nowSec), walletRetireBody).statusCode() == 401) {
                    "retirement DPoP with invalid jti '$badJti' must be rejected with 401"
                }
            }

            // Finding 16/#4 (R16): 120-second drain barrier MUST be enforced before accepting prior-generation retirement!
            // At commitTime + 2s and commitTime + 119s, retirement MUST be refused with 409 and 0 invalidated indices.
            val earlyResp2s = postWalletRetirement(
                runId, committedReceipt, signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), nowSec), walletRetireBody,
            )
            check(earlyResp2s.statusCode() == 409 && repository.poaInvalidCount(id) == 0L && repository.outboxCount(id, "POA_WALLET_RETIREMENT_INVALID") == 0L) {
                "retirement 2s after successor commit must be refused with 409, got ${earlyResp2s.statusCode()}"
            }
            clock.advanceMillis(117_999) // One millisecond before 120 seconds from the fractional commit.
            val earlyResp119s = postWalletRetirement(
                runId, committedReceipt, signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond), walletRetireBody,
            )
            check(earlyResp119s.statusCode() == 409 && repository.poaInvalidCount(id) == 0L && repository.outboxCount(id, "POA_WALLET_RETIREMENT_INVALID") == 0L) {
                "retirement 119s after successor commit must be refused with 409, got ${earlyResp119s.statusCode()}"
            }

            // Advance 1s to exact commitTime + 120s -> drain barrier elapsed, retirement succeeds!
            clock.advanceMillis(2)
            val barrierNowSec = clock.instant().epochSecond

            // Valid signed retirement receipt + valid bound family DPoP proof at +120s -> 200 and retires gen 1.
            database.sql("UPDATE poa_status_reference SET credential_valid_until=:expired WHERE association_id=:id")
                .bind("expired", clock.instant().minusSeconds(1)).bind("id", id).fetch().rowsUpdated().block()
            val firstDpopJti = newAssociationId()
            val validDpop = signDpop(familyKey, committedReceipt, retireEndpoint, firstDpopJti, barrierNowSec)
            val walletRetireResp = postWalletRetirement(runId, committedReceipt, validDpop, walletRetireBody)
            check(walletRetireResp.statusCode() == 200) { "wallet retirement returned ${walletRetireResp.statusCode()}" }
            check(walletRetireResp.body().size == POA_RETIREMENT_PADDED_BYTES)
            check(walletRetireResp.headers().firstValue("content-encoding").orElse("") == "bgow-pad-v1")
            val decodedResp = JSON.readTree(PoaBgowPad.decode(walletRetireResp.body(), POA_RETIREMENT_PADDED_BYTES))
            check(decodedResp["results"].size() == 30)
            val coverResponseNames = setOf("content-type", "content-encoding", "content-length", "cache-control")
            check(walletRetireResp.headers().map().keys == coverResponseNames)
            check(repository.poaInvalidCount(id) == 30L && repository.outboxCount(id, "POA_WALLET_RETIREMENT_INVALID") == 1L)

            // Replaying same DPoP jti -> 401; replaying same binding with fresh DPoP -> 200 byte-identical padded response.
            check(postWalletRetirement(runId, committedReceipt, validDpop, walletRetireBody).statusCode() == 401)
            val idempotentResp = postWalletRetirement(
                runId, committedReceipt, signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), barrierNowSec), walletRetireBody,
            )
            check(idempotentResp.statusCode() == 200 && idempotentResp.body().contentEquals(walletRetireResp.body()))

            // Finding 5 (post-retirement): GET /poa/v1/{runId}/list-1 now reflects all 30 retired gen-1 indices as INVALID (1)
            // while gen-2 indices remain VALID (0).
            val bitsAfterRetire = decodePoaListBits(getPoaList(runId, 1), uri)
            check(actualRefs.all { bitsAfterRetire[it.index] == 1 }) { "retired gen-1 indices must be INVALID (1) in published status list" }
            check(gen2Refs.all { bitsAfterRetire[it.index] == 0 }) { "active gen-2 indices must remain VALID (0) in published status list" }

            // Internal retire endpoint remains idempotent too.
            val retire = JSON.createObjectNode().put("run_id", runId).put("generation_id", 1).set("references", refs)
            val retired = actualClient.retire(RetirementCommand(runId, 1, actualRefs))
            check(!highS(retired.signature.bytes()))
            requireEvidence(post("retire", retire), "command_digest")
            check(repository.poaInvalidCount(id) == 30L && repository.outboxCount(id, "POA_WALLET_RETIREMENT_INVALID") == 1L)

            val issuedRefs = issueProofOfAgeWithHttpStatusAtSubsecond(
                clock.instant(), runId, actualClient, wiaDigest, signer.keyPair, plannedTeardown = plannedTeardown,
            )
            check(issuedRefs.size == 30 && issuedRefs.all { it.validUntil == clock.instant().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS) })

            // --- R15 #11: Replay of committed wallet retirement 25h later (before teardown) still returns 200 byte-identical ---
            clock.advanceSeconds(25 * 3600L)
            val replayAfter25h = postWalletRetirement(
                runId, committedReceipt,
                signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                walletRetireBody,
            )
            check(replayAfter25h.statusCode() == 200 && replayAfter25h.body().contentEquals(walletRetireResp.body())) {
                "wallet retirement replay 25h after commit (before teardown) must return 200 byte-identical, got ${replayAfter25h.statusCode()}"
            }

            // --- R15 #13: Missing or wrong mandatory cover headers (Accept-Encoding, Cache-Control, Content-Length) rejected ---
            fun postRawRetirement(
                headers: Map<String, String>,
                body: ByteArray = walletRetireBody,
                chunked: Boolean = false,
            ): CoverResponse = postCover(server.port(), runId, headers, body, chunked)
            val validHeaders = mapOf(
                "Content-Type" to POA_RETIREMENT_REQUEST_CONTENT_TYPE,
                "Content-Encoding" to "bgow-pad-v1",
                "Accept-Encoding" to "bgow-pad-v1",
                "Cache-Control" to "no-store",
                "Authorization" to "DPoP $committedReceipt",
                "DPoP" to signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
            )
            for (extra in listOf("Cookie", "User-Agent", "X-Extra")) {
                val rejected = postRawRetirement(validHeaders + (extra to "extra"))
                check(rejected.statusCode() == 400 && rejected.headers().map().keys == coverResponseNames)
            }
            check(postRawRetirement(validHeaders - "Accept-Encoding").statusCode() == 400) { "missing Accept-Encoding must be rejected" }
            check(postRawRetirement(validHeaders + ("Accept-Encoding" to "gzip")).statusCode() == 400) { "wrong Accept-Encoding must be rejected" }
            check(postRawRetirement(validHeaders - "Cache-Control").statusCode() == 400) { "missing Cache-Control must be rejected" }
            check(postRawRetirement(validHeaders + ("Cache-Control" to "no-cache")).statusCode() == 400) { "wrong Cache-Control must be rejected" }
            check(postRawRetirement(validHeaders, chunked = true).statusCode() == 400) { "missing Content-Length (chunked) must be rejected" }
            // R23 #6: Out-of-order wire headers and non-POST methods MUST return exact padded 32,768-byte cover errors.
            val swappedHeaders = listOf(
                "DPoP" to validHeaders.getValue("DPoP"),
                "Authorization" to validHeaders.getValue("Authorization"),
                "Content-Type" to validHeaders.getValue("Content-Type"),
                "Content-Encoding" to "bgow-pad-v1",
                "Accept-Encoding" to "bgow-pad-v1",
                "Content-Length" to walletRetireBody.size.toString(),
                "Cache-Control" to "no-store",
            )
            val reorderedResp = postCover(server.port(), runId, emptyMap(), walletRetireBody, rawOrderedHeaders = swappedHeaders)
            check(reorderedResp.statusCode() == 400 && reorderedResp.body().size == POA_RETIREMENT_PADDED_BYTES &&
                reorderedResp.headers().firstValue("content-encoding").orElse("") == "bgow-pad-v1") {
                "out-of-order cover headers must return padded 400, got ${reorderedResp.statusCode()} size=${reorderedResp.body().size}"
            }
            for (wrongMethod in listOf("GET", "PUT", "DELETE")) {
                val methodResp = postCover(server.port(), runId, validHeaders, ByteArray(0), method = wrongMethod)
                check(methodResp.statusCode() == 400 && methodResp.body().size == POA_RETIREMENT_PADDED_BYTES &&
                    methodResp.headers().firstValue("content-encoding").orElse("") == "bgow-pad-v1" &&
                    methodResp.headers().firstValue("cache-control").orElse("") == "no-store") {
                    "non-POST $wrongMethod on retirement cover route must return padded 400, got ${methodResp.statusCode()} size=${methodResp.body().size}"
                }
            }

            // --- R15 #2: Prepared-only receipt (before successor association commits) MUST be refused ---
            val gen3Id = newAssociationId()
            val gen3RefsJson = post("allocate", JSON.createObjectNode().put("run_id", runId).put("association_id", gen3Id)
                .put("count", 30).put("valid_until", validUntil.epochSecond))["references"]
            val gen3Assoc = JSON.createObjectNode().put("profile_id", profile).put("association_id", gen3Id).put("run_id", runId)
                .put("created_at", clock.instant().epochSecond).put("expires_at", validUntil.epochSecond)
                .put("wia_status_uri", wiaUri).put("wia_status_index", 1).put("wia_status_exp", statusExp.epochSecond)
                .put("ka_status_uri", kaUri).put("ka_status_index", 2).put("ka_status_exp", statusExp.epochSecond)
                .set("proof_of_age_status_references", gen3RefsJson)
            val gen3PriorNode = JSON.createObjectNode().put("run_id", runId).put("generation_id", 2).set("references", gen2RefsJson)
            val gen3BindingNode = JSON.createObjectNode().put("family_dpop_jkt", familyJkt).put("successor_generation_id", 3)
            val gen3PrepareReq = JSON.createObjectNode().set("association", gen3Assoc)
                .set("prior", gen3PriorNode).set("retirement_binding", gen3BindingNode)
            val gen3PreparedReceipt = post("associations/prepare", gen3PrepareReq)["retirement_authorization_receipt"].asString()
            check(gen3PreparedReceipt != "NONE")

            val gen2Ordered30 = JSON.createArrayNode().also { arr ->
                gen2Refs.forEach { ref ->
                    arr.add(JSON.createObjectNode().put("credential_ordinal", ref.ordinal)
                        .put("list_uri", ref.uri).put("status_index", ref.index))
                }
            }
            val gen2RetireInner = Jcs.encode(
                JSON.createObjectNode().put("profile_id", profile).put("run_id", runId)
                    .put("generation_id", 2).put("target_status", "INVALID")
                    .set("ordered_30_status_references", gen2Ordered30),
            )
            val gen2RetireBody = PoaBgowPad.encode(gen2RetireInner, POA_RETIREMENT_PADDED_BYTES, SecureRandom())
            val preparedOnlyResp = postWalletRetirement(
                runId, gen3PreparedReceipt,
                signDpop(familyKey, gen3PreparedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(preparedOnlyResp.statusCode() == 401) {
                "prepared-only receipt before successor commits must be refused with 401, got ${preparedOnlyResp.statusCode()}"
            }
            check(repository.poaInvalidCount(gen2Id) == 0L && repository.outboxCount(gen2Id, "POA_WALLET_RETIREMENT_INVALID") == 0L)

            // Commit gen 3 at +4s so committedReceipt != gen3PreparedReceipt; stale preparedReceipt must still be refused!
            clock.advanceSeconds(4)
            val gen3CommitResp = post("associations/commit", gen3PrepareReq.deepCopy().put("retirement_authorization_receipt", gen3PreparedReceipt))
            val gen3CommittedReceipt = gen3CommitResp["retirement_authorization_receipt"].asString()
            check(gen3CommittedReceipt != gen3PreparedReceipt)
            val stalePreparedResp = postWalletRetirement(
                runId, gen3PreparedReceipt,
                signDpop(familyKey, gen3PreparedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(stalePreparedResp.statusCode() == 401 && repository.poaInvalidCount(gen2Id) == 0L)

            // Advance past gen 3's 120s drain barrier so gen 2 retirement is now eligible.
            clock.advanceMillis(120_001)

            // --- R16 #5: Missing committed_receipt on committed successor row MUST fail closed (401), never fall back or skip ---
            database.sql("UPDATE poa_lifecycle_reservation SET committed_receipt=NULL WHERE association_id=:id")
                .bind("id", gen3Id).fetch().rowsUpdated().block()
            val nullCommittedWithPreparedResp = postWalletRetirement(
                runId, gen3PreparedReceipt,
                signDpop(familyKey, gen3PreparedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(nullCommittedWithPreparedResp.statusCode() == 401 && repository.poaInvalidCount(gen2Id) == 0L) {
                "NULL committed_receipt must NOT fall back to prepared receipt, got ${nullCommittedWithPreparedResp.statusCode()}"
            }
            database.sql("UPDATE poa_lifecycle_reservation SET retirement_receipt=NULL WHERE association_id=:id")
                .bind("id", gen3Id).fetch().rowsUpdated().block()
            val bothNullResp = postWalletRetirement(
                runId, gen3CommittedReceipt,
                signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(bothNullResp.statusCode() == 401 && repository.poaInvalidCount(gen2Id) == 0L) {
                "NULL committed_receipt and NULL retirement_receipt must fail closed with 401, got ${bothNullResp.statusCode()}"
            }
            // Restore committed_receipt & retirement_receipt for gen 3.
            database.sql("UPDATE poa_lifecycle_reservation SET committed_receipt=:committed, retirement_receipt=:prepared WHERE association_id=:id")
                .bind("committed", gen3CommittedReceipt).bind("prepared", gen3PreparedReceipt).bind("id", gen3Id)
                .fetch().rowsUpdated().block()

            // --- R15 #1 + R16 #10: Durable PENDING binding survives cascade rollback and enforces conflict before retry ---
            database.sql(
                """CREATE OR REPLACE FUNCTION fail_wallet_retirement_insert() RETURNS trigger AS $$
                   BEGIN
                       RAISE EXCEPTION 'simulated wallet retirement response persistence failure';
                   END;
                   $$ LANGUAGE plpgsql""",
            ).fetch().rowsUpdated().block()
            database.sql(
                """CREATE TRIGGER trg_fail_wallet_retirement_insert
                   BEFORE INSERT ON poa_wallet_retirement
                   FOR EACH ROW EXECUTE FUNCTION fail_wallet_retirement_insert()""",
            ).fetch().rowsUpdated().block()
            val atomicDpopJti = newAssociationId()
            val atomicFailure = try {
                runCatching { postWalletRetirement(
                    runId, gen3CommittedReceipt,
                    signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, atomicDpopJti, clock.instant().epochSecond),
                    gen2RetireBody,
                ) }.exceptionOrNull()
            } finally {
                database.sql("DROP TRIGGER IF EXISTS trg_fail_wallet_retirement_insert ON poa_wallet_retirement").fetch().rowsUpdated().block()
                database.sql("DROP FUNCTION IF EXISTS fail_wallet_retirement_insert()").fetch().rowsUpdated().block()
            }
            check(atomicFailure is java.io.IOException) { "A DB failure must abort the cover exchange" }
            // Zero status bits flipped, zero outbox rows committed, zero cascaded_at, zero dpop_replay committed!
            check(repository.poaInvalidCount(gen2Id) == 0L) { "rolled-back retirement must leave 0 poa_status_reference invalid" }
            check(repository.outboxCount(gen2Id, "POA_WALLET_RETIREMENT_INVALID") == 0L) { "rolled-back retirement must write 0 outbox rows" }
            val gen2Uncascaded = database.sql("SELECT cascaded_at IS NULL AS uncascaded FROM poa_association WHERE association_id=:id")
                .bind("id", gen2Id).map { row, _ -> row.get("uncascaded", Boolean::class.javaObjectType)!! }.one().block()
            check(gen2Uncascaded == true) { "rolled-back retirement must leave cascaded_at NULL" }
            val bitsAfterRollback = decodePoaListBits(getPoaList(runId, 1), uri)
            check(gen2Refs.all { bitsAfterRollback[it.index] == 0 }) { "rolled-back retirement must leave status_index_allocation bits VALID" }

            // R16 #10: Verify the durable PENDING binding survived the Transaction 2 rollback!
            val pendingBindingState = database.sql(
                "SELECT state, committed_at IS NULL AS uncommitted FROM poa_wallet_retirement_binding WHERE association_id=:id AND run_id=:run",
            ).bind("id", gen2Id).bind("run", runId).map { row, _ ->
                row.get("state", String::class.java)!! to row.get("uncommitted", Boolean::class.javaObjectType)!!
            }.one().block()
            check(pendingBindingState == ("PENDING" to true)) {
                "durable PENDING binding must survive cascade rollback, got $pendingBindingState"
            }
            // Conflicting binding for the same (run_id, family_dpop_jkt, generation_id=2) MUST be rejected with 409 while PENDING!
            database.sql(
                "UPDATE poa_wallet_retirement_binding SET binding_digest=:other WHERE association_id=:id",
            ).bind("other", "f".repeat(64)).bind("id", gen2Id).fetch().rowsUpdated().block()
            val pendingConflictResp = postWalletRetirement(
                runId, gen3CommittedReceipt,
                signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(pendingConflictResp.statusCode() == 409 && repository.poaInvalidCount(gen2Id) == 0L) {
                "conflicting request against durable PENDING binding must return 409, got ${pendingConflictResp.statusCode()}"
            }
            // Restore exact binding digest and retry with the EXACT SAME DPoP jti -> succeeds and transitions to COMMITTED!
            database.sql(
                "UPDATE poa_wallet_retirement_binding SET binding_digest=:exact WHERE association_id=:id",
            ).bind("exact", sha256Hex(gen2RetireInner)).bind("id", gen2Id).fetch().rowsUpdated().block()
            val atomicRetryResp = postWalletRetirement(
                runId, gen3CommittedReceipt,
                signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, atomicDpopJti, clock.instant().epochSecond),
                gen2RetireBody,
            )
            check(atomicRetryResp.statusCode() == 200 && repository.poaInvalidCount(gen2Id) == 30L && repository.outboxCount(gen2Id, "POA_WALLET_RETIREMENT_INVALID") == 1L)
            val committedBindingState = database.sql(
                "SELECT state, committed_at IS NOT NULL AS committed FROM poa_wallet_retirement_binding WHERE association_id=:id AND run_id=:run",
            ).bind("id", gen2Id).bind("run", runId).map { row, _ ->
                row.get("state", String::class.java)!! to row.get("committed", Boolean::class.javaObjectType)!!
            }.one().block()
            check(committedBindingState == ("COMMITTED" to true)) {
                "binding must transition to COMMITTED after successful cascade, got $committedBindingState"
            }

            // --- R24 #4: REAL HTTP/2 (h2c) wire test proving swapped pseudo-header order is rejected & canonical succeeds ---
            run {
                fun encodeNeverIndexed(headers: List<Pair<String, String>>): ByteArray {
                    val out = java.io.ByteArrayOutputStream()
                    for ((name, value) in headers) {
                        out.write(0x10)
                        fun writeStr(s: String) {
                            val bytes = s.toByteArray(Charsets.US_ASCII)
                            if (bytes.size < 127) out.write(bytes.size) else {
                                out.write(127)
                                var rem = bytes.size - 127
                                while (rem >= 128) { out.write((rem and 0x7f) or 0x80); rem = rem ushr 7 }
                                out.write(rem)
                            }
                            out.write(bytes)
                        }
                        writeStr(name); writeStr(value)
                    }
                    return out.toByteArray()
                }
                fun writeFrame(out: java.io.OutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
                    out.write(byteArrayOf(
                        ((payload.size ushr 16) and 0xff).toByte(),
                        ((payload.size ushr 8) and 0xff).toByte(),
                        (payload.size and 0xff).toByte(),
                        type.toByte(), flags.toByte(),
                        ((stream ushr 24) and 0x7f).toByte(), ((stream ushr 16) and 0xff).toByte(),
                        ((stream ushr 8) and 0xff).toByte(), (stream and 0xff).toByte(),
                    ))
                    out.write(payload)
                }
                fun sendH2cRetire(pseudoHeaders: List<Pair<String, String>>, dpopProof: String): Pair<Int, ByteArray> {
                    val regular = listOf(
                        "authorization" to "DPoP $gen3CommittedReceipt",
                        "dpop" to dpopProof,
                        "content-type" to POA_RETIREMENT_REQUEST_CONTENT_TYPE,
                        "content-encoding" to "bgow-pad-v1",
                        "accept-encoding" to "bgow-pad-v1",
                        "content-length" to gen2RetireBody.size.toString(),
                        "cache-control" to "no-store",
                    )
                    java.net.Socket("127.0.0.1", server.port()).use { sock ->
                        sock.soTimeout = 10_000
                        val out = java.io.BufferedOutputStream(sock.getOutputStream())
                        val inp = java.io.BufferedInputStream(sock.getInputStream())
                        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        writeFrame(out, 4, 0, 0, byteArrayOf(0, 1, 0, 0, 0, 0))
                        writeFrame(out, 1, 4, 1, encodeNeverIndexed(pseudoHeaders + regular))
                        var off = 0
                        while (off < gen2RetireBody.size) {
                            val chunk = minOf(16_384, gen2RetireBody.size - off)
                            val end = off + chunk == gen2RetireBody.size
                            writeFrame(out, 0, if (end) 1 else 0, 1, gen2RetireBody.copyOfRange(off, off + chunk))
                            off += chunk
                        }
                        out.flush()
                        var status = -1
                        val respBody = java.io.ByteArrayOutputStream()
                        while (true) {
                            val hdr = ByteArray(9)
                            var r = 0
                            while (r < 9) { val n = inp.read(hdr, r, 9 - r); check(n >= 0); r += n }
                            val len = ((hdr[0].toInt() and 0xff) shl 16) or ((hdr[1].toInt() and 0xff) shl 8) or (hdr[2].toInt() and 0xff)
                            val type = hdr[3].toInt() and 0xff
                            val flags = hdr[4].toInt() and 0xff
                            val payload = ByteArray(len)
                            var pr = 0
                            while (pr < len) { val n = inp.read(payload, pr, len - pr); check(n >= 0); pr += n }
                            when (type) {
                                4 -> if (flags and 1 == 0) { writeFrame(out, 4, 1, 0, ByteArray(0)); out.flush() }
                                1 -> {
                                    val decoded = io.netty.handler.codec.http2.DefaultHttp2HeadersDecoder(false)
                                        .decodeHeaders(1, io.netty.buffer.Unpooled.wrappedBuffer(payload))
                                    status = decoded.status().toString().toInt()
                                }
                                0 -> {
                                    respBody.write(payload)
                                    if (flags and 1 != 0) return status to respBody.toByteArray()
                                }
                            }
                        }
                    }
                }
                val retirePath = "/proof-of-age/v1/$runId/prior-generation-retirements"
                val (swappedStatus, swappedBody) = sendH2cRetire(
                    listOf(":method" to "POST", ":scheme" to "https", ":path" to retirePath, ":authority" to "status.bg-open-wallet.test"),
                    signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                )
                check(swappedStatus == 400 && swappedBody.size == POA_RETIREMENT_PADDED_BYTES) {
                    "Swapped HTTP/2 pseudo-header order on PoA retirement must return padded 400, got $swappedStatus (${swappedBody.size} bytes)"
                }
                val (okStatus, okBody) = sendH2cRetire(
                    listOf(":method" to "POST", ":scheme" to "https", ":authority" to "status.bg-open-wallet.test", ":path" to retirePath),
                    signDpop(familyKey, gen3CommittedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                )
                check(okStatus == 200 && okBody.size == POA_RETIREMENT_PADDED_BYTES) {
                    "Canonical HTTP/2 pseudo-header order on PoA retirement must return padded 200, got $okStatus (${okBody.size} bytes)"
                }
                println("PROOF R24-#4 status_poa_h2_pseudo_header_order swapped=400 canonical=200")
            }

            // --- R24 #13: 30-item PoA batch landing EXACTLY on index 9,216 seals list-1 AND opens/links list-2 in SAME transaction ---
            run {
                val rolloverRunId = newAssociationId()
                val rolloverInputs = inputs.copy(runId = rolloverRunId)
                val rolloverLifecycle = PoaInternalLifecycle(rolloverInputs, StatusStateStore(repository, seal), repository, database, transactions, database, lifecycleSigner, seal)
                val rolloverServer = HttpServer.create().host("127.0.0.1").port(0)
                    .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaLifecycleRouter(PoaLifecycleHttp(bearer, rolloverLifecycle))))).bindNow()
                try {
                    fun postRollover(path: String, node: ObjectNode): ObjectNode {
                        val req = HttpRequest.newBuilder(URI("http://127.0.0.1:${rolloverServer.port()}$POA_LIFECYCLE_PATH/$path"))
                            .header("Content-Type", "application/json").header("Accept", "application/json")
                            .header("Authorization", "Bearer $bearer")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(Jcs.encode(node))).build()
                        val resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray())
                        check(resp.statusCode() == 200) { "rollover $path failed: ${resp.statusCode()} ${String(resp.body())}" }
                        return JSON.readTree(resp.body()) as ObjectNode
                    }
                    // Initial 30-item batch opens list-1 (assigned_count = 30).
                    postRollover("allocate", JSON.createObjectNode().put("run_id", rolloverRunId)
                        .put("association_id", newAssociationId()).put("count", 30).put("valid_until", validUntil.epochSecond))
                    val list1Id = "$rolloverRunId:poa:1"
                    // Advance list-1 to 9,186 assigned (exactly 30 below STATUS_ROLLOVER_ASSIGNMENTS = 9,216).
                    val fillCount = STATUS_ROLLOVER_ASSIGNMENTS - 60
                    database.sql(
                        """UPDATE status_index_allocation SET index_state='ASSIGNED', status_value=0, assigned_at=:now
                           WHERE list_id=:id AND status_index IN (
                               SELECT status_index FROM status_index_allocation
                               WHERE list_id=:id AND index_state='UNUSED_ALLOCATABLE'
                               ORDER BY status_index LIMIT :fill
                           )""",
                    ).bind("now", clock.instant()).bind("id", list1Id).bind("fill", fillCount).fetch().rowsUpdated().block()
                    database.sql("UPDATE status_list SET assigned_count=:assigned WHERE list_id=:id")
                        .bind("assigned", STATUS_ROLLOVER_ASSIGNMENTS - 30).bind("id", list1Id).fetch().rowsUpdated().block()

                    // Now allocate a 30-item batch landing EXACTLY on index 9,216!
                    val exactRefs = postRollover("allocate", JSON.createObjectNode().put("run_id", rolloverRunId)
                        .put("association_id", newAssociationId()).put("count", 30).put("valid_until", validUntil.epochSecond))["references"]
                    check(exactRefs.size() == 30)
                    check((0 until 30).all { exactRefs[it]["list_uri"].asString() == "$issuer/poa/v1/$rolloverRunId/list-1" })

                    // In that EXACT same transaction, list-1 MUST be frozen AND successor list-2 MUST be opened & linked!
                    val list1Row = database.sql(
                        "SELECT assigned_count, allocation_frozen, successor_list_id FROM status_list WHERE list_id=:id",
                    ).bind("id", list1Id).map { row, _ ->
                        Triple(
                            row.get("assigned_count", Int::class.javaObjectType)!!,
                            row.get("allocation_frozen", Boolean::class.javaObjectType)!!,
                            row.get("successor_list_id", String::class.java),
                        )
                    }.one().block()!!
                    check(list1Row == Triple(STATUS_ROLLOVER_ASSIGNMENTS, true, "$rolloverRunId:poa:2")) {
                        "list-1 must be frozen and linked to list-2 immediately upon landing on 9,216, got $list1Row"
                    }
                    val list2Row = database.sql(
                        "SELECT assigned_count, allocation_frozen FROM status_list WHERE list_id=:id",
                    ).bind("id", "$rolloverRunId:poa:2").map { row, _ ->
                        row.get("assigned_count", Int::class.javaObjectType)!! to row.get("allocation_frozen", Boolean::class.javaObjectType)!!
                    }.one().block()
                    check(list2Row == (0 to false)) { "successor list-2 must be open immediately with 0 assigned, got $list2Row" }
                    println("PROOF R24-#13 exact_9216_batch_rollover=immediate list1_frozen=true list2_linked=true")
                } finally {
                    rolloverServer.disposeNow()
                }
            }

            // --- R16 #6 (status-service): Internal POST /retire also invalidates allocated-but-uncommitted reservations ---
            val uncommittedId = newAssociationId()
            val uncommittedRefs = actualClient.allocate(runId, uncommittedId, 30, validUntil)
            val beforeUncommittedRetire = getPoaList(runId, 1)
            val bitsBeforeUncommittedRetire = decodePoaListBits(beforeUncommittedRetire, uri)
            check(uncommittedRefs.all { bitsBeforeUncommittedRetire[it.index] == 0 })
            val uncommittedEvidence = actualClient.retire(RetirementCommand(runId, 99L, uncommittedRefs))
            check(!highS(uncommittedEvidence.signature.bytes()))
            check(getPoaList(runId, 1).body().contentEquals(beforeUncommittedRetire.body()))
            clock.advanceSeconds(1)
            val bitsAfterUncommittedRetire = decodePoaListBits(getPoaList(runId, 1), uri)
            check(uncommittedRefs.all { bitsAfterUncommittedRetire[it.index] == 1 }) {
                "retiring an allocated-but-uncommitted reservation must invalidate all 30 status slots"
            }

            // --- R15 #10: Pre-V6 committed daily association (committed_receipt/committed_at NULL) does not re-sign with retry now ---
            val gen3AssocCreatedAt = database.sql("SELECT created_at FROM poa_association WHERE association_id=:id")
                .bind("id", gen3Id).map { row, _ -> row.get("created_at", Instant::class.java)!! }.one().block()!!
            database.sql("UPDATE poa_lifecycle_reservation SET committed_receipt=NULL, committed_at=NULL WHERE association_id=:id")
                .bind("id", gen3Id).fetch().rowsUpdated().block()
            clock.advanceSeconds(60)
            val preV6Retry1 = post("associations/commit", gen3PrepareReq.deepCopy().put("retirement_authorization_receipt", gen3PreparedReceipt))
            clock.advanceSeconds(30)
            val preV6Retry2 = post("associations/commit", gen3PrepareReq.deepCopy().put("retirement_authorization_receipt", gen3PreparedReceipt))
            check(preV6Retry1["retirement_authorization_receipt"].asString() == gen3PreparedReceipt) {
                "pre-V6 committed daily association retry must return historical prepared receipt, not re-sign with now"
            }
            check(preV6Retry1["committed_at"].asLong() == gen3AssocCreatedAt.epochSecond) {
                "pre-V6 committed_at must be deterministic historical created_at (${gen3AssocCreatedAt.epochSecond}), got ${preV6Retry1["committed_at"].asLong()}"
            }
            check(preV6Retry2["retirement_authorization_receipt"].asString() == preV6Retry1["retirement_authorization_receipt"].asString() &&
                preV6Retry2["committed_at"].asLong() == preV6Retry1["committed_at"].asLong())

            // --- R15 #14: Cached PoA status list advertises remaining TTL (max-age=1 at 899s, no-store at <1s) ---
            val alignedEpoch = clock.instant().epochSecond + 1800L
            clock.advanceSeconds(alignedEpoch - clock.instant().epochSecond)
            val alignedClock = MutableClock(Instant.ofEpochSecond(alignedEpoch))
            val cacheInputs = inputs.copy(clock = alignedClock)
            val cacheHttp = PoaPublicHttp(cacheInputs, repository, database, transactions, seal, releaseDelay = Duration.ZERO)
            val cacheServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(cacheHttp)))).bindNow()
            try {
                fun fetchList(): HttpResponse<ByteArray> = client.send(
                    HttpRequest.newBuilder(URI("http://127.0.0.1:${cacheServer.port()}/poa/v1/$runId/list-1"))
                        .header("Accept", "application/statuslist+jwt").GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray(),
                )
                val freshResp = fetchList()
                check(freshResp.statusCode() == 200)
                val freshCc = freshResp.headers().firstValue("cache-control").orElse("")
                check("max-age=900" in freshCc && "public" in freshCc) { "expected max-age=900, got $freshCc" }
                alignedClock.advanceSeconds(899)
                val agedResp = fetchList()
                check(agedResp.statusCode() == 200 && agedResp.body().contentEquals(freshResp.body()))
                val agedCc = agedResp.headers().firstValue("cache-control").orElse("")
                check("max-age=1" in agedCc && "max-age=900" !in agedCc) { "expected max-age=1 at 899s age, got $agedCc" }
                alignedClock.advanceMillis(500)
                val subSecondResp = fetchList()
                check(subSecondResp.statusCode() == 200)
                val subSecondCc = subSecondResp.headers().firstValue("cache-control").orElse("")
                check(subSecondCc == "no-store") { "expected no-store with <1s remaining, got $subSecondCc" }
            } finally {
                cacheServer.disposeNow()
            }

            // --- R16 #16: Resample `now` AFTER DB load when computing Cache-Control: max-age on cached PoA lists ---
            val r16BaseEpoch = alignedEpoch + 3600L
            val r16ClockCalls = AtomicLong(0)
            var r16StepOnSecondCall = 0L
            var r16CurrentBase = Instant.ofEpochSecond(r16BaseEpoch)
            val advancingClock = object : java.time.Clock() {
                override fun getZone() = java.time.ZoneOffset.UTC
                override fun withZone(zone: java.time.ZoneId) = this
                override fun instant(): Instant {
                    val call = r16ClockCalls.incrementAndGet()
                    // Call 1 = pre-DB-load `loadNow`, Call 2 = post-DB-load `responseNow`.
                    return if (call >= 2L) r16CurrentBase.plusSeconds(r16StepOnSecondCall) else r16CurrentBase
                }
            }
            val r16CacheHttp = PoaPublicHttp(inputs.copy(clock = advancingClock), repository, database, transactions, seal, releaseDelay = Duration.ZERO)
            val r16CacheServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(r16CacheHttp)))).bindNow()
            try {
                fun fetchR16List(): HttpResponse<ByteArray> = client.send(
                    HttpRequest.newBuilder(URI("http://127.0.0.1:${r16CacheServer.port()}/poa/v1/$runId/list-1"))
                        .header("Accept", "application/statuslist+jwt").GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray(),
                )
                // Prime cache at r16BaseEpoch (ttlDeadline = r16BaseEpoch + 900).
                r16ClockCalls.set(0); r16StepOnSecondCall = 0L
                check(fetchR16List().statusCode() == 200)
                // Advance loadNow to +895s, and simulate DB load taking 3s so responseNow = +898s -> max-age MUST be 2 (NOT 5!).
                r16CurrentBase = Instant.ofEpochSecond(r16BaseEpoch + 895L)
                r16ClockCalls.set(0); r16StepOnSecondCall = 3L
                val delayedHit = fetchR16List()
                check(delayedHit.statusCode() == 200)
                val delayedCc = delayedHit.headers().firstValue("cache-control").orElse("")
                check("max-age=2" in delayedCc && "max-age=5" !in delayedCc) {
                    "post-DB-load resampled max-age must be 2 (not stale pre-load 5), got $delayedCc"
                }
                // Advance loadNow to +897s, and simulate DB load taking 5s so responseNow = +902s (past TTL!) -> MUST be no-store!
                r16CurrentBase = Instant.ofEpochSecond(r16BaseEpoch + 897L)
                r16ClockCalls.set(0); r16StepOnSecondCall = 5L
                val staleHit = fetchR16List()
                check(staleHit.statusCode() == 200)
                val staleCc = staleHit.headers().firstValue("cache-control").orElse("")
                check(staleCc == "no-store") {
                    "post-DB-load stale cached list must advertise no-store (never positive max-age), got $staleCc"
                }
            } finally {
                r16CacheServer.disposeNow()
            }

            // --- R15 #12 + R16 #11: 5,000–5,100 ms release window (floor AND >5,100 ms overrun ceiling) ---
            val realTimeCover = PoaPublicHttp(inputs, repository, database, transactions, seal)
            val realTimeServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(realTimeCover)))).bindNow()
            try {
                val started = System.nanoTime()
                val oversized = postCover(realTimeServer.port(), runId, validHeaders,
                    ByteArray(POA_RETIREMENT_PADDED_BYTES + 1), uploadPauseMillis = 2_000)
                check(oversized.statusCode() == 400 && oversized.body().size == POA_RETIREMENT_PADDED_BYTES)
                check(Duration.ofNanos(System.nanoTime() - started).seconds >= 7)
            } finally {
                realTimeServer.disposeNow()
            }
            val recordedDelays = CopyOnWriteArrayList<Duration>()
            val monotonicNanos = AtomicLong(1_000_000_000L)
            val timedHttp = PoaPublicHttp(
                inputs, repository, database, transactions, seal,
                releaseDelay = Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MS),
                nanoTime = { monotonicNanos.addAndGet(10_000_000L) }, // advances 10ms per observation
                delayScheduler = { d -> recordedDelays.add(d); Mono.just(0L) },
            )
            val timedServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(timedHttp)))).bindNow()
            try {
                // 1. Header error path: body MUST be read completely first, and release window held to 5,000 ms - elapsed.
                val errResp = postCover(timedServer.port(), runId, validHeaders - "Accept-Encoding", walletRetireBody)
                check(errResp.statusCode() == 400 && errResp.body().size == POA_RETIREMENT_PADDED_BYTES)
                check(recordedDelays.size == 1 && recordedDelays[0] == Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MS - 10L)) {
                    "header error path must wait remaining 5,000 ms window from body completion, got $recordedDelays"
                }

                // 2. Success path (idempotent replay): also waits remaining 5,000 ms window from body completion!
                val okResp = postWalletRetirement(runId, committedReceipt,
                    signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                    walletRetireBody, timedServer.port())
                check(okResp.statusCode() == 200 && okResp.body().contentEquals(walletRetireResp.body()))
                check(recordedDelays.size == 2 && recordedDelays[1] == Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MS - 10L)) {
                    "success path must wait remaining 5,000 ms window from body completion, got $recordedDelays"
                }
            } finally {
                timedServer.disposeNow()
            }

            // Reject a response whose actual release boundary exceeds 5,100 ms.
            val overrunClockCalls = AtomicLong(0)
            val overrunHttp = PoaPublicHttp(
                inputs, repository, database, transactions, seal,
                releaseDelay = Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MS),
                releaseWindowMax = Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MAX_MS),
                nanoTime = {
                    val c = overrunClockCalls.incrementAndGet()
                    // Advance past the ceiling after the scheduled delay completes.
                    if (c <= 2L) 1_000_000_000L else 7_000_000_000L
                },
                delayScheduler = { Mono.just(0L) },
            )
            val overrunServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(overrunHttp)))).bindNow()
            try {
                val failed = runCatching {
                    postWalletRetirement(runId, committedReceipt,
                        signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                        walletRetireBody, overrunServer.port())
                }.exceptionOrNull()
                check(failed is java.io.IOException)
            } finally {
                overrunServer.disposeNow()
            }
            database.sql(
                """CREATE FUNCTION slow_retirement_binding() RETURNS trigger AS $$
                   BEGIN
                       PERFORM pg_sleep(6);
                       RETURN NEW;
                   END;
                   $$ LANGUAGE plpgsql""",
            ).fetch().rowsUpdated().block()
            database.sql(
                """CREATE TRIGGER slow_retirement_binding BEFORE UPDATE ON poa_wallet_retirement_binding
                   FOR EACH ROW EXECUTE FUNCTION slow_retirement_binding()""",
            ).fetch().rowsUpdated().block()
            val slowHttp = PoaPublicHttp(inputs, repository, database, transactions, seal)
            val slowServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(slowHttp)))).bindNow()
            try {
                val started = System.nanoTime()
                val failure = runCatching {
                    postWalletRetirement(runId, committedReceipt,
                        signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                        walletRetireBody, slowServer.port())
                }.exceptionOrNull()
                val elapsed = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
                check(failure is java.io.IOException && elapsed in 5_000..5_100) {
                    "Slow retirement DB work must abort promptly, elapsed=${elapsed}ms, outcome=$failure"
                }
            } finally {
                slowServer.disposeNow()
                database.sql("DROP TRIGGER slow_retirement_binding ON poa_wallet_retirement_binding").fetch().rowsUpdated().block()
                database.sql("DROP FUNCTION slow_retirement_binding()").fetch().rowsUpdated().block()
            }

            clock.advanceMillis(Duration.between(clock.instant(), inputs.plannedTeardown.minusSeconds(6)).toMillis())
            database.sql(
                """CREATE FUNCTION cross_teardown_in_binding() RETURNS trigger AS $$
                   BEGIN
                       PERFORM pg_sleep(1);
                       RETURN NEW;
                   END;
                   $$ LANGUAGE plpgsql""",
            ).fetch().rowsUpdated().block()
            database.sql(
                """CREATE TRIGGER cross_teardown_in_binding BEFORE UPDATE ON poa_wallet_retirement_binding
                   FOR EACH ROW EXECUTE FUNCTION cross_teardown_in_binding()""",
            ).fetch().rowsUpdated().block()
            val crossingJti = newAssociationId()
            val crossingProof = signDpop(familyKey, committedReceipt, retireEndpoint, crossingJti, clock.instant().epochSecond)
            val crossing = java.util.concurrent.CompletableFuture.supplyAsync {
                postWalletRetirement(runId, committedReceipt, crossingProof, walletRetireBody)
            }
            try {
                val deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos()
                while (database.sql("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event='PgSleep') AS sleeping")
                        .map { row, _ -> row.get("sleeping", Boolean::class.javaObjectType)!! }.one().block() != true
                ) {
                    check(System.nanoTime() < deadline) { "Retirement did not enter the blocked transaction" }
                    Thread.sleep(10)
                }
                clock.advanceSeconds(7)
                check(crossing.get(3, java.util.concurrent.TimeUnit.SECONDS).statusCode() == 410)
            } finally {
                database.sql("DROP TRIGGER cross_teardown_in_binding ON poa_wallet_retirement_binding").fetch().rowsUpdated().block()
                database.sql("DROP FUNCTION cross_teardown_in_binding()").fetch().rowsUpdated().block()
            }
            clock.advanceSeconds(-7)
            check(postWalletRetirement(runId, committedReceipt, crossingProof, walletRetireBody).statusCode() == 200) {
                "Crossing teardown must roll back the DPoP replay reservation"
            }
            val boundaryHttp = PoaPublicHttp(inputs, repository, database, transactions, seal,
                delayScheduler = {
                    clock.advanceSeconds(7)
                    Mono.just(0L)
                })
            val boundaryServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(poaPublicRouter(boundaryHttp)))).bindNow()
            try {
                val late = postWalletRetirement(runId, committedReceipt,
                    signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), clock.instant().epochSecond),
                    walletRetireBody, boundaryServer.port())
                check(late.statusCode() == 410)
            } finally {
                boundaryServer.disposeNow()
            }
            clock.advanceMillis(Duration.between(clock.instant(), validUntil.minusSeconds(10)).toMillis())
            fun prepareShortAssociation(expiresAt: Instant): Pair<String, ObjectNode> {
                val associationId = newAssociationId()
                val allocated = post("allocate", JSON.createObjectNode().put("run_id", runId).put("association_id", associationId)
                    .put("count", 30).put("valid_until", expiresAt.epochSecond))["references"]
                val node = association.deepCopy().put("association_id", associationId).put("created_at", clock.instant().epochSecond)
                    .put("expires_at", expiresAt.epochSecond).set("proof_of_age_status_references", allocated)
                val command = JSON.createObjectNode().set("association", node)
                val prepared = post("associations/prepare", command)["retirement_authorization_receipt"].asString()
                return associationId to command.put("retirement_authorization_receipt", prepared)
            }
            val (expiredId, expiredCommit) = prepareShortAssociation(validUntil.minusSeconds(5))
            requireEvidence(post("associations/commit", expiredCommit), "commit_digest")
            clock.advanceSeconds(6)
            val expiredRefs = expiredCommit["association"]["proof_of_age_status_references"]
            requireEvidence(post("retire", JSON.createObjectNode().put("run_id", runId).put("generation_id", 100)
                .set("references", expiredRefs)), "command_digest")
            check(repository.poaInvalidCount(expiredId) == 30L)

            val (lockedId, lockedCommit) = prepareShortAssociation(validUntil.minusSeconds(1))
            check(post("associations/commit", lockedCommit)["commit_digest"].isString)
            val lockedRetire = JSON.createObjectNode().put("run_id", runId).put("generation_id", 101)
                .set("references", lockedCommit["association"]["proof_of_age_status_references"])
            val rejectedAllocationId = newAssociationId()
            val rejectedAllocation = JSON.createObjectNode().put("run_id", runId).put("association_id", rejectedAllocationId)
                .put("count", 30).put("valid_until", validUntil.epochSecond)
            fun crossWithLock(lock: String, waitingQuery: String, request: () -> HttpResponse<ByteArray>) {
                val hold = Mono.from(database.connectionFactory.create()).block()!!
                val before = clock.instant()
                try {
                    Mono.from(hold.beginTransaction()).block()
                    reactor.core.publisher.Flux.from(hold.createStatement(lock).execute())
                        .flatMap { result -> result.map { _, _ -> true } }.single().block()
                    val response = java.util.concurrent.CompletableFuture.supplyAsync(request)
                    val waitUntil = System.nanoTime() + Duration.ofSeconds(5).toNanos()
                    while (database.sql(
                            """SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                               AND query LIKE :query) AS waiting""",
                        ).bind("query", waitingQuery).map { row, _ -> row.get("waiting", Boolean::class.javaObjectType)!! }
                            .one().block() != true
                    ) {
                        check(System.nanoTime() < waitUntil) { "PoA mutation never reached its lock" }
                        Thread.sleep(10)
                    }
                    clock.advanceSeconds(70)
                    Mono.from(hold.commitTransaction()).block()
                    val rejected = response.get(5, java.util.concurrent.TimeUnit.SECONDS)
                    check(rejected.statusCode() == 503 && JSON.readTree(rejected.body())["error"].asString() == "TEARDOWN_SEALED")
                } finally {
                    clock.advanceMillis(Duration.between(clock.instant(), before).toMillis())
                    Mono.from(hold.close()).block()
                }
            }
            crossWithLock("SELECT pg_advisory_xact_lock(164884126, 201)", "%pg_advisory_xact_lock(164884126, 201)%") {
                send("allocate", rejectedAllocation)
            }
            check(post("allocations/lookup", JSON.createObjectNode().put("run_id", runId)
                .put("association_id", rejectedAllocationId))["valid_until"].isNull)
            crossWithLock("SELECT association_id FROM poa_association WHERE association_id='$lockedId' FOR UPDATE",
                "%poa_association WHERE association_id=%FOR UPDATE%") {
                send("retire", lockedRetire)
            }
            check(repository.poaInvalidCount(lockedId) == 0L)
            check(repository.outboxCount(lockedId, "POA_INTERNAL_RETIREMENT_INVALID") == 0L)
            val prepareLockedId = newAssociationId()
            val prepareExpiry = validUntil.minusSeconds(1)
            val prepareRefs = post("allocate", JSON.createObjectNode().put("run_id", runId)
                .put("association_id", prepareLockedId).put("count", 30).put("valid_until", prepareExpiry.epochSecond))["references"]
            val prepareLocked = JSON.createObjectNode().set("association", association.deepCopy()
                .put("association_id", prepareLockedId).put("created_at", clock.instant().epochSecond)
                .put("expires_at", prepareExpiry.epochSecond).set("proof_of_age_status_references", prepareRefs))
            crossWithLock("SELECT association_id FROM poa_lifecycle_reservation WHERE association_id='$prepareLockedId' FOR UPDATE",
                "%poa_lifecycle_reservation%FOR UPDATE%") {
                send("associations/prepare", prepareLocked)
            }
            check(database.sql("SELECT retirement_receipt IS NULL AS absent FROM poa_lifecycle_reservation WHERE association_id=:id")
                .bind("id", prepareLockedId).map { row, _ -> row.get("absent", Boolean::class.javaObjectType)!! }.one().block() == true)
            val (commitLockedId, commitLocked) = prepareShortAssociation(validUntil.minusSeconds(1))
            val connection = reactor.core.publisher.Mono.from(database.connectionFactory.create()).block()!!
            try {
                Mono.from(connection.beginTransaction()).block()
                reactor.core.publisher.Flux.from(connection.createStatement(
                    "SELECT association_id FROM poa_lifecycle_reservation WHERE association_id=$1 FOR UPDATE",
                ).bind(0, commitLockedId).execute()).flatMap { result -> result.map { row, _ -> row.get(0)!! } }.single().block()
                val trying = java.util.concurrent.CompletableFuture.supplyAsync { send("associations/commit", commitLocked) }
                val timeout = System.nanoTime() + Duration.ofSeconds(5).toNanos()
                while (database.sql(
                        """SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                           AND query LIKE '%poa_lifecycle_reservation%FOR UPDATE%') AS waiting""",
                    ).map { row, _ -> row.get("waiting", Boolean::class.javaObjectType)!! }.one().block() != true
                ) {
                    check(System.nanoTime() < timeout) { "Association commit did not reach its locked reservation" }
                    Thread.sleep(10)
                }
                clock.advanceSeconds(70)
                Mono.from(connection.commitTransaction()).block()
                val rejected = trying.get(5, java.util.concurrent.TimeUnit.SECONDS)
                check(rejected.statusCode() == 503 && JSON.readTree(rejected.body())["error"].asString() == "TEARDOWN_SEALED")
                check(repository.loadAssociation(commitLockedId) == null && repository.outboxCount(commitLockedId, "ASSOCIATION_REGISTERED") == 0L)
            } finally {
                Mono.from(connection.close()).block()
            }
            println("PROOF R15+R16-poa-http drain_barrier_120s=enforced null_committed_receipt=401 pending_binding_durable=true cover_overrun_5100ms=aborted max_age_resampled=true")
        }
    } finally {
        server.disposeNow()
    }
}
