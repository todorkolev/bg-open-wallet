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
import java.time.Instant
import java.time.temporal.ChronoUnit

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
    val profile = "synthetic-proof-of-age-mdoc-v1"
    val bearer = "test-status-workload-token"
    val wiaDigest = "ab".repeat(32)
    database.sql("""CREATE TABLE wp_issuance_process(wia_digest text, wia_status_uri text,
        wia_status_index integer, wia_status_expires_at text)""").fetch().rowsUpdated().block()
    database.sql("CREATE TABLE wp_unit(unit_handle text PRIMARY KEY, state text NOT NULL)").fetch().rowsUpdated().block()
    database.sql("""CREATE TABLE wp_mobile_wia_status(wia_digest text, unit_handle text, wia_status_uri text,
        wia_status_index integer, wia_status_expires_at text)""").fetch().rowsUpdated().block()
    database.sql("INSERT INTO wp_issuance_process VALUES(:digest,:uri,1,:expiry)")
        .bind("digest", wiaDigest).bind("uri", wiaUri).bind("expiry", validUntil.toString()).fetch().rowsUpdated().block()
    val seal = PrivateOperationSeal.inMemoryForTest()
    val inputs = StatusRuntimeInputs(profile, runId, now.minusSeconds(1), validUntil.plusSeconds(60), listOf(signer),
        TestAuthority(), InMemorySnapshotPersistence(), InMemoryPublishedObjectStore(), PairSnapshotHeartbeatPublisher {},
        UpstreamStatusReader { UpstreamState.VALID }, clock, poaLifecycleSigner = signer, issuer = issuer)
    val lifecycle = PoaInternalLifecycle(inputs, StatusStateStore(repository, seal), repository, database, transactions, database, signer, seal)
    val publicHttp = PoaPublicHttp(inputs, repository, database, transactions, seal)
    val routes = poaLifecycleRouter(PoaLifecycleHttp(bearer, lifecycle)).andOther(poaPublicRouter(publicHttp))
    val server = HttpServer.create().host("127.0.0.1").port(0)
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
            ): HttpResponse<ByteArray> {
                val req = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.port()}/proof-of-age/v1/$pathRunId/prior-generation-retirements"))
                    .header("Content-Type", POA_RETIREMENT_REQUEST_CONTENT_TYPE)
                    .header("Content-Encoding", "bgow-pad-v1")
                    .header("Accept-Encoding", "bgow-pad-v1")
                    .header("Cache-Control", "no-store")
                receipt?.let { req.header("Authorization", "DPoP $it") }
                dpop?.let { req.header("DPoP", it) }
                return client.send(req.POST(HttpRequest.BodyPublishers.ofByteArray(paddedBody)).build(),
                    HttpResponse.BodyHandlers.ofByteArray())
            }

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
            check(wia == UpstreamStatus(wiaUri, 1, validUntil))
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
                .put("wia_status_uri", wiaUri).put("wia_status_index", 1).put("wia_status_exp", validUntil.epochSecond)
                .put("ka_status_uri", kaUri).put("ka_status_index", 2).put("ka_status_exp", validUntil.epochSecond)
                .set("proof_of_age_status_references", refs)
            val prepare = JSON.createObjectNode().set("association", association)
            val actualAssociation = StatusAssociation(profile, runId, id, wia, UpstreamStatus(kaUri, 2, validUntil),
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
                .put("wia_status_uri", wiaUri).put("wia_status_index", 1).put("wia_status_exp", validUntil.epochSecond)
                .put("ka_status_uri", kaUri).put("ka_status_index", 2).put("ka_status_exp", validUntil.epochSecond)
                .set("proof_of_age_status_references", gen2RefsJson)
            val priorNode = JSON.createObjectNode().put("run_id", runId).put("generation_id", 1).set("references", refs)
            val bindingNode = JSON.createObjectNode().put("family_dpop_jkt", familyJkt).put("successor_generation_id", 2)
            val gen2PrepareReq = JSON.createObjectNode().set("association", gen2Assoc)
                .set("prior", priorNode).set("retirement_binding", bindingNode)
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

            // Valid signed retirement receipt + valid bound family DPoP proof -> 200 and retires gen 1.
            val firstDpopJti = newAssociationId()
            val validDpop = signDpop(familyKey, committedReceipt, retireEndpoint, firstDpopJti, nowSec)
            val walletRetireResp = postWalletRetirement(runId, committedReceipt, validDpop, walletRetireBody)
            check(walletRetireResp.statusCode() == 200) { "wallet retirement returned ${walletRetireResp.statusCode()}" }
            check(walletRetireResp.body().size == POA_RETIREMENT_PADDED_BYTES)
            check(walletRetireResp.headers().firstValue("content-encoding").orElse("") == "bgow-pad-v1")
            val decodedResp = JSON.readTree(PoaBgowPad.decode(walletRetireResp.body(), POA_RETIREMENT_PADDED_BYTES))
            check(decodedResp["results"].size() == 30)
            check(repository.poaInvalidCount(id) == 30L && repository.outboxCount(id, "POA_CASCADE_INVALID") == 1L)

            // Replaying same DPoP jti -> 401; replaying same binding with fresh DPoP -> 200 byte-identical padded response.
            check(postWalletRetirement(runId, committedReceipt, validDpop, walletRetireBody).statusCode() == 401)
            val idempotentResp = postWalletRetirement(
                runId, committedReceipt, signDpop(familyKey, committedReceipt, retireEndpoint, newAssociationId(), nowSec), walletRetireBody,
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
            check(repository.poaInvalidCount(id) == 30L && repository.outboxCount(id, "POA_CASCADE_INVALID") == 1L)

            val issuedRefs = issueProofOfAgeWithHttpStatusAtSubsecond(clock.instant(), runId, actualClient, wiaDigest, signer.keyPair)
            check(issuedRefs.size == 30 && issuedRefs.all { it.validUntil == clock.instant().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS) })
        }
    } finally {
        server.disposeNow()
    }
}
