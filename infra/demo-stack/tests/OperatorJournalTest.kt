package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorActor
import bg.openwallet.apps.operatorportal.OperatorIdentity
import bg.openwallet.apps.operatorportal.OperatorModule
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.OperatorRole
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.infra.keys.BootstrapBinding
import bg.openwallet.infra.keys.RunBootstrapJws
import bg.openwallet.infra.keys.RunHorizon
import bg.openwallet.trustpublication.CanonicalTrustProfile
import bg.openwallet.trustpublication.ProjectionNamespace
import bg.openwallet.trustpublication.RefusalCode
import bg.openwallet.trustpublication.TrustRefusal
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID

fun main() {
    val directory = Files.createTempDirectory("demo-operator-test-")
    try {
        val time = object : Clock() {
            var current: Instant = Instant.parse("2026-01-01T00:00:00Z")
            override fun instant() = current
            override fun getZone(): ZoneId = ZoneOffset.UTC
            override fun withZone(zone: ZoneId): Clock = Clock.fixed(current, zone)
        }
        val module = OperatorModule.INCIDENT
        fun actor(subject: String, role: OperatorRole) =
            OperatorActor(subject, OperatorIdentity(module, setOf(role), Long.MAX_VALUE, "", ""))
        val maker = actor("fixture-maker", OperatorRole.MAKER)
        val checker = actor("fixture-checker", OperatorRole.CHECKER)
        val makerKey = p256()
        val checkerKey = p256()
        val pinFile = directory.resolve("pins.json")
        Files.write(pinFile, canonical(mapOf("keys" to mapOf(maker.subject to b64(makerKey.public.encoded),
            checker.subject to b64(checkerKey.public.encoded)), "registrars" to emptyMap<String, String>())))
        val pins = OperatorApprovalPins(pinFile)
        Files.createDirectory(directory.resolve("containment"))
        fun openAuthority() = DemoOperatorAuthority(module, directory, time, pins)
        fun approval(actor: OperatorActor, key: KeyPair, details: JsonObject, change: String): JsonObject {
            val proof = jws(mapOf("alg" to "ES256", "kid" to kid("operator-approval", key.public),
                "typ" to "application/vnd.bg-open-wallet.demo-operator-approval.v1+jws"),
                mapOf("run_id" to run, "sub" to actor.subject, "aud" to "app-operator-incident",
                    "iat" to time.current.epochSecond, "exp" to time.current.epochSecond + 300,
                    "jti" to b64(hash(UUID.randomUUID().toString().toByteArray()).copyOf(16)),
                    "command" to digest(canonical(details)), "change" to change), key)
            return details + ("approval" to proof)
        }
        fun proposal(action: String, target: String, version: Int) = mapOf("action" to action, "reference" to target, "version" to version)
            .let { details -> approval(maker, makerKey, details, digest(canonical(details))) }
        fun DemoOperatorAuthority.propose(action: String, target: String, version: Int): JsonObject =
            write(maker, proposal(action, target, version)).also { check(it.first == 202) }.second
        fun decision(pending: JsonObject, action: String, target: String, version: Int): JsonObject =
            approval(checker, checkerKey, mapOf("action" to "APPROVE_CHANGE", "reference" to pending.getValue("reference"), "version" to 1),
                digest(canonical(mapOf("action" to action, "reference" to target, "version" to version))))
        fun refused(code: String, perform: () -> Unit) {
            check((runCatching(perform).exceptionOrNull() as? OperatorRefusal)?.code == code)
        }
        val target = "INCIDENT-DEADLINE"
        val audit = directory.resolve("incident-audit.ndjson")
        val index = directory.resolve("incident-index.json")
        val (notice, retry) = openAuthority().use { authority ->
            for ((version, action) in listOf("TRIAGE", "CONTAIN").withIndex()) {
                check(authority.write(checker, decision(authority.propose(action, target, version), action, target, version)).first == 200)
            }
            val pending = authority.propose("REQUEST_REVOCATION_NOTICE", target, 2)
            val approve = decision(pending, "REQUEST_REVOCATION_NOTICE", target, 2)
            check(authority.write(checker, approve).second["reason"] == "RECEIVER_OUTCOME_UNKNOWN")
            pending.getValue("reference") as String to approve
        }
        Files.createDirectory(directory.resolve("notifications"))
        time.current = time.current.plusSeconds(86_400)
        lateinit var beforeTerminal: ByteArray
        openAuthority().use { authority ->
            repeat(7) { authority.propose("TRIAGE", "INCIDENT-QUOTA-$it", 0) }
            refused("BACKEND_UNAVAILABLE") { authority.write(maker, proposal("TRIAGE", "INCIDENT-NEXT", 0)) }
            beforeTerminal = Files.readAllBytes(index)
            refused("PACKAGE_REJECTED") { authority.write(checker, retry) }
            authority.propose("TRIAGE", "INCIDENT-NEXT", 0)
        }
        val afterTerminal = Files.readAllBytes(audit)
        val persisted = parseJson(Files.readAllBytes(index))
        check(notice !in jsonObject(persisted["active"]) &&
            jsonObject(jsonObject(persisted["completed"])[notice])["refusalCode"] == "PACKAGE_REJECTED")
        println("PASS terminal dispatch refusal releases the maker's pending slot")

        // Model a crash after a durable append but before the next index checkpoint.
        Files.write(index, beforeTerminal)
        openAuthority().use { authority ->
            refused("PACKAGE_REJECTED") { authority.write(checker, retry) }
        }
        check(Files.readAllBytes(audit).contentEquals(afterTerminal))
        val events = mutableListOf<JsonObject>()
        OperatorJournal(directory, module.id, run).events(events::add)
        check(events.count { it["outcome"] == "REFUSED" && it["event"] == "OPERATION_EXECUTED" } == 1)
        println("PASS terminal outcome and admission index recover from the audit suffix exactly once")

        time.current = time.current.plusSeconds(300)
        openAuthority().close()
        check(jsonObject(parseJson(Files.readAllBytes(index))["active"]).isEmpty() &&
            Files.readAllBytes(audit).contentEquals(afterTerminal))
        println("PASS startup prunes expired pending proposals while retaining audit history")
    } finally {
        directory.toFile().deleteRecursively()
    }
    testDemoTrustRound24()
}

private fun testDemoTrustRound24() {
    val root = Files.createTempDirectory("demo-trust-r24-")
    try {
        val profile = CanonicalTrustProfile.load()
        val materialDir = root.resolve("material").also { Files.createDirectories(it) }
        val stateDir = root.resolve("trust-state").also { Files.createDirectories(it) }
        val deviceRootPath = root.resolve("device-root.der")
        val rpGenesisPath = root.resolve("rp-genesis.jws")
        val rpChainPath = root.resolve("rp-chain.json")
        val pidGenesisPath = root.resolve("pid-genesis.jws")
        val tlsRootPath = root.resolve("tls-root.pem")

        writeKey(materialDir, "trust-projection")
        writeKey(materialDir, "trusted-time")
        val rpKey = writeKey(materialDir, "rp-projection-signer")
        val pidKey = writeKey(materialDir, "demo-pid-status")
        val deviceKey = p256()

        val testClock = object : Clock() {
            var current: Instant = Instant.parse("2026-09-01T10:00:00Z")
            override fun instant() = current
            override fun getZone(): ZoneId = ZoneOffset.UTC
            override fun withZone(zone: ZoneId): Clock = Clock.fixed(current, zone)
        }
        val start = testClock.current
        val end = start.plusSeconds(2 * 86_400L)
        val archive = end.plusSeconds(31 * 86_400L)

        // Stage exact RP and PID genesis JWSs from their authoritative keys.
        val rpPayload = json.createObjectNode()
            .put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", run)
            .set("records", json.createArrayNode())
        val rpEnvelope = json.createObjectNode()
            .put("profile_id", profile.profileId).put("run_id", run).put("sequence", 0)
            .put("issued_at", start.toString()).put("expires_at", start.plusSeconds(86_400).toString())
            .put("previous_digest", profile.emptyChainValue)
            .put("payload_digest", digest(canonical(rpPayload)))
            .set("payload", rpPayload)
        val rpGenesis = jws(
            mapOf("alg" to "ES256", "kid" to kid("rp-projection-signer", rpKey.public),
                "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"),
            rpEnvelope, rpKey,
        )
        Files.writeString(rpGenesisPath, rpGenesis)
        Files.writeString(rpChainPath, json.writeValueAsString(listOf(rpGenesis)))
        val pidGenesis = ensurePidSnapshotGenesis(pidKey, run, start, profile.profileId, pidGenesisPath)

        // Finding 5: missing device-signing root MUST fail closed (never generate an unrelated root).
        check(runCatching {
            prepareDemoTrustRuntime(
                profile, run, stateDir, materialDir, tlsRootPath, deviceRootPath,
                rpGenesisPath, rpChainPath, pidGenesisPath, testClock,
                initialStartLeadSeconds = 0L, waitForInitialSecond = false,
            )
        }.isFailure) { "missing staged device root must fail closed" }

        // Stage exact device-signing root DER matching DeviceSigning.kt!
        val deviceRootCert = demoDeviceSigningRootCertificate(deviceKey, start, archive)
        Files.write(deviceRootPath, deviceRootCert.encoded)

        // First boot at exact runStart (lead=0 so runStart == testClock.current).
        val inputs1 = prepareDemoTrustRuntime(
            profile, run, stateDir, materialDir, tlsRootPath, deviceRootPath,
            rpGenesisPath, rpChainPath, pidGenesisPath, testClock,
            initialStartLeadSeconds = 0L, waitForInitialSecond = false,
        )

        // Finding 5: published SYNTHETIC_DEVICE_SIGNING root matches exact staged device root DER & SPKI!
        val roots = json.readTree(inputs1.bootstrap.trustRoots.bytes()) as ArrayNode
        val deviceRow = roots.filterIsInstance<ObjectNode>().single { it.field("trust_domain_id") == "SYNTHETIC_DEVICE_SIGNING" }
        check(deviceRow.field("root_der_sha256") == digest(deviceRootCert.encoded))
        check(deviceRow.field("root_spki_sha256") == digest(deviceRootCert.publicKey.encoded))

        // Finding 6: pinned RP and PID genesis digests match exact staged genesis bytes!
        check(inputs1.bootstrap.genesisDigests["PROJECTION_RP_REGISTRY"] == digest(rpGenesis.toByteArray(Charsets.US_ASCII)))
        check(inputs1.bootstrap.genesisDigests["STATUS_PID_PAIR_SNAPSHOT"] == digest(pidGenesis.toByteArray(Charsets.US_ASCII)))

        // Finding 13: zero DEMO_... synthetic artifact IDs in key_history; release-manifest-signer carries RELEASE_SIGNED_MANIFEST!
        val history = json.readTree(inputs1.bootstrap.keyHistory.bytes()) as ArrayNode
        for (row in history.filterIsInstance<ObjectNode>()) {
            val artifacts = (row["artifact_ids"] as ArrayNode).toList().map { it.asString() }
            check(artifacts.none { it.startsWith("DEMO_") }) { "synthetic DEMO_ artifact ID found: $artifacts" }
        }
        val releaseRow = history.filterIsInstance<ObjectNode>().single { it.field("logical_key_id") == "release-manifest-signer" }
        check((releaseRow["artifact_ids"] as ArrayNode).toList().map { it.asString() } == listOf("RELEASE_SIGNED_MANIFEST"))

        // Finding 9: Demo's own bootstrap JWS passes BOTH BootstrapVerifier (done above) AND ops-keys RunBootstrapJws!
        val savedState = json.readTree(Files.readAllBytes(stateDir.resolve("run-bootstrap.json"))) as ObjectNode
        val bootstrapCompact = savedState.field("bootstrap_compact_jws")
        val bootstrapSpki = Base64.getDecoder().decode(savedState.field("bootstrap_signer_spki_b64"))
        val bootstrapPayloadNode = json.readTree(inputs1.bootstrap.payload.bytes()) as ObjectNode
        val binding = BootstrapBinding(
            horizon = RunHorizon(
                profile.profileId, profile.executionOverlay, run,
                Instant.parse(bootstrapPayloadNode.field("generated_at")),
                inputs1.bootstrap.context.runStart,
                inputs1.bootstrap.context.teardown,
            ),
            signerVersionId = kid(profile.bootstrapLogicalKeyId, java.security.KeyFactory.getInstance("EC")
                .generatePublic(java.security.spec.X509EncodedKeySpec(bootstrapSpki))),
            signerSpki = bootstrapSpki,
            trustRootRowsSha256 = digest(inputs1.bootstrap.trustRoots.bytes()),
            lockSha256 = "0".repeat(64),
            sequenceZeroDigests = inputs1.bootstrap.genesisDigests,
        )
        RunBootstrapJws.verify(bootstrapCompact, binding)

        // Finding 7a: Restarting under the same run_id after time advances reloads exact bootstrap, horizon, successor, and chains!
        testClock.current = start.plusSeconds(120)
        val inputs2 = prepareDemoTrustRuntime(
            profile, run, stateDir, materialDir, tlsRootPath, deviceRootPath,
            rpGenesisPath, rpChainPath, pidGenesisPath, testClock,
            initialStartLeadSeconds = 0L, waitForInitialSecond = false,
        )
        check(inputs2.bootstrap.compactDigest == inputs1.bootstrap.compactDigest)
        check(inputs2.bootstrap.context == inputs1.bootstrap.context)
        check(inputs2.successorTrustSigner.keyVersionId == inputs1.successorTrustSigner.keyVersionId)
        val projNs = ProjectionNamespace(profile.projection.artifactId, profile.profileId, run)
        check(inputs2.projectionPersistence.load(projNs)?.objects?.size == 1)

        // Finding 7b: Restarting after missing the initial signing second (empty projection.chain + clock > run_start)
        // MUST refuse cleanly without backdating!
        Files.deleteIfExists(stateDir.resolve("projection.chain"))
        val missed = runCatching {
            prepareDemoTrustRuntime(
                profile, run, stateDir, materialDir, tlsRootPath, deviceRootPath,
                rpGenesisPath, rpChainPath, pidGenesisPath, testClock,
                initialStartLeadSeconds = 0L, waitForInitialSecond = false,
            )
        }.exceptionOrNull()
        check(missed is TrustRefusal && missed.code == RefusalCode.RECOVERY_CHAIN_INVALID) {
            "missed initial signing second must refuse cleanly without backdating, got $missed"
        }
        println("PASS demo trust round24: device-root, RP/PID genesis, durable restart, canonical artifacts, and broker parity")
    } finally {
        root.toFile().deleteRecursively()
    }
}
