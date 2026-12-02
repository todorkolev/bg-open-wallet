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
import java.security.Signature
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
        UpstreamStatusReader { UpstreamState.VALID }, clock)
    val lifecycle = PoaInternalLifecycle(inputs, StatusStateStore(repository, seal), repository, database, transactions, database, signer, seal)
    val routes = poaLifecycleRouter(PoaLifecycleHttp(bearer, lifecycle))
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
            val retire = JSON.createObjectNode().put("run_id", runId).put("generation_id", 1).set("references", refs)
            val retired = actualClient.retire(RetirementCommand(runId, 1, actualRefs))
            check(!highS(retired.signature.bytes()))
            requireEvidence(post("retire", retire), "command_digest")
            check(repository.poaInvalidCount(id) == 30L && repository.outboxCount(id, "POA_CASCADE_INVALID") == 1L)
            val issuedRefs = issueProofOfAgeWithHttpStatusAtSubsecond(now, runId, actualClient, wiaDigest, signer.keyPair)
            check(issuedRefs.size == 30 && issuedRefs.all { it.validUntil == now.plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS) })
        }
    } finally {
        server.disposeNow()
    }
}
