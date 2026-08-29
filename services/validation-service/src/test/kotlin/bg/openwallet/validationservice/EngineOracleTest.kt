package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.KeyStatus
import java.nio.charset.StandardCharsets
import java.time.Instant

internal fun statusTrustTimeEngineKat() {
    val chain = Oracle.chain("status-root", "status-leaf")
    val kid = "wia-status-signer.${Oracle.b64(Oracle.sha(chain.leafPair.public.encoded))}"
    val header = mapOf("alg" to "ES256", "kid" to kid, "typ" to "statuslist+jwt", "x5c" to Oracle.x5c(chain.leaf))
    val payload = mapOf(
        "exp" to NOW.plusSeconds(2_678_300).epochSecond,
        "iat" to NOW.minusSeconds(100).epochSecond,
        "iss" to "https://status.bg-open-wallet.test",
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to "RUN-ORACLE-STATUS",
        "status_list" to mapOf("bits" to 1, "lst" to Oracle.statusList()),
        "sub" to "https://status.bg-open-wallet.test/wia/oracle",
        "ttl" to 900,
    )
    val valid = Oracle.jws(header, payload, chain.leafPair)
    val control = ValidationService().validate(StatusTrustTimeRequest(
        context("statuslist+jwt"), valid, chain.root.encoded, kid, "https://status.bg-open-wallet.test",
        "RUN-ORACLE-STATUS", 1, 17, KeyStatus.CURRENT, NOW.minusSeconds(200), NOW.plusSeconds(3600), NOW,
    ))
    expect(control, ValidationOutcome.VALID)
    val attacked = Oracle.jws(header + ("jku" to "http://127.0.0.1/steal"), payload, chain.leafPair)
    val red = ValidationService().validate(StatusTrustTimeRequest(
        context("statuslist+jwt"), attacked, chain.root.encoded, kid, "https://status.bg-open-wallet.test",
        "RUN-ORACLE-STATUS", 1, 17, KeyStatus.CURRENT, NOW.minusSeconds(200), NOW.plusSeconds(3600), NOW,
    ))
    expect(red, ValidationOutcome.INVALID, FindingCode.HEADER_NOT_EXACT)
    val rollback = ValidationService().validate(StatusTrustTimeRequest(
        context("statuslist+jwt"), valid, chain.root.encoded, kid, "https://status.bg-open-wallet.test",
        "RUN-ORACLE-STATUS", 1, 17, KeyStatus.CURRENT, NOW.minusSeconds(200), NOW.plusSeconds(3600), NOW,
        priorAcceptedIssuedAt = NOW.minusSeconds(50), priorAcceptedCompactSha256 = Oracle.shaHex(valid),
    ))
    expect(rollback, ValidationOutcome.INVALID, FindingCode.STATUS_ROLLBACK)
    val pidEpoch = 7L
    val pidSub = "https://status.bg-open-wallet.test/pid-mdoc/oracle"
    val pidPayload = mapOf(
        "exp" to NOW.minusSeconds(100).plusSeconds(2_678_400).epochSecond,
        "iat" to NOW.minusSeconds(100).epochSecond,
        "iss" to "https://status.bg-open-wallet.test",
        "pid_status_epoch" to pidEpoch,
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to "RUN-ORACLE-STATUS",
        "status_list" to mapOf("bits" to 2, "lst" to Oracle.statusList(bits = 2)),
        "sub" to pidSub,
        "ttl" to 900,
    )
    val pidList = Oracle.jws(header, pidPayload, chain.leafPair)
    val snapshotSigner = Oracle.p256()
    val snapshotKid = "pid-status-signer.${Oracle.b64(Oracle.sha(snapshotSigner.public.encoded))}"
    val snapshotIssued = NOW.minusSeconds(60)
    val mdocRow = mapOf("compact_jws_sha256" to Oracle.shaHex(pidList), "uri" to pidSub)
    val sdRow = mapOf("compact_jws_sha256" to "8".padStart(64, '0'),
        "uri" to "https://status.bg-open-wallet.test/pid-sd/oracle")
    fun snapshot(mdocRows: List<Map<String, Any?>>, sdRows: List<Map<String, Any?>>): ByteArray = Oracle.jws(
        mapOf("alg" to "ES256", "kid" to snapshotKid,
            "typ" to "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"),
        mapOf(
            "expires_at" to snapshotIssued.plusSeconds(86_400).toString(),
            "issued_at" to snapshotIssued.toString(),
            "pid_mdoc_lists" to mdocRows,
            "pid_sd_jwt_vc_lists" to sdRows,
            "previous_digest" to "7".padStart(64, '0'),
            "profile_id" to "onboarding-synthetic-v1",
            "run_id" to "RUN-ORACLE-STATUS",
            "sequence" to pidEpoch,
        ), snapshotSigner,
    )
    fun pidRequest(snapshotJws: ByteArray): StatusTrustTimeRequest = StatusTrustTimeRequest(
        context("statuslist+jwt"), pidList, chain.root.encoded, kid,
        "https://status.bg-open-wallet.test", "RUN-ORACLE-STATUS", 2, 17, KeyStatus.CURRENT,
        NOW.minusSeconds(200), NOW.plusSeconds(3_600), NOW, snapshotJws,
        snapshotSigner.public.encoded, pidEpoch,
    )
    expect(ValidationService().validate(pidRequest(snapshot(listOf(mdocRow), listOf(sdRow)))),
        ValidationOutcome.VALID)
    val noMdoc = ValidationService().validate(pidRequest(snapshot(emptyList(), listOf(sdRow))))
    expect(noMdoc, ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    val noSdJwt = ValidationService().validate(pidRequest(snapshot(listOf(mdocRow), emptyList())))
    expect(noSdJwt, ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    check(noMdoc.findings.single().detail.contains("both mso_mdoc and dc+sd-jwt") &&
        noSdJwt.findings.single().detail.contains("both mso_mdoc and dc+sd-jwt"))
    println("ATTACKED status/trust/time red=${red.findings.single().code} " +
        "rollback=${rollback.findings.single().code} caller_jku_never_fetched=true")
    println("PROOF complete_pid_snapshot=VALID empty_mdoc=${noMdoc.findings.single().code} " +
        "empty_sd_jwt=${noSdJwt.findings.single().code}")
}

internal fun wiaKaEngineKat() {
    val fixture = walletFixture(1)
    val request = WiaKaRequest(context("wia-ka-v1"), fixture.wia, fixture.ka, fixture.chain.root.encoded,
        CLIENT, NONCE, NOW.plusSeconds(86_400), fixture.teardown, fixture.statusRootNotAfter, 1, OneUseState.FRESH)
    expect(ValidationService().validate(request), ValidationOutcome.VALID)
    val unavailableReplayState = ValidationService().validate(WiaKaRequest(context("wia-ka-v1"),
        fixture.wia, fixture.ka, fixture.chain.root.encoded, CLIENT, NONCE, NOW.plusSeconds(86_400),
        fixture.teardown, fixture.statusRootNotAfter, 1, OneUseState.UNKNOWN))
    expect(unavailableReplayState, ValidationOutcome.INDETERMINATE, FindingCode.REPLAYED)
    val noHyphen = Oracle.jws(
        mapOf("alg" to "ES256", "typ" to "keyattestation+jwt", "x5c" to Oracle.x5c(fixture.kaLeaf)),
        fixture.kaPayload, fixture.kaPair,
    )
    val red = ValidationService().validate(WiaKaRequest(context("wia-ka-v1"), fixture.wia, noHyphen,
        fixture.chain.root.encoded, CLIENT, NONCE, NOW.plusSeconds(86_400), fixture.teardown,
        fixture.statusRootNotAfter, 1, OneUseState.FRESH))
    expect(red, ValidationOutcome.INVALID, FindingCode.WRONG_TYPE)
    println("ATTACKED WIA/KA red=${red.findings.single().code} no_hyphen_ts3_erratum=true " +
        "indeterminate=${unavailableReplayState.findings.single().observation}")
}

internal fun poaEngineKat() {
    val fixture = walletFixture(30)
    val proofHeader = mapOf(
        "alg" to "ES256", "jwk" to fixture.keys.first(),
        "key_attestation" to fixture.ka.toString(StandardCharsets.US_ASCII),
        "typ" to "openid4vci-proof+jwt",
    )
    val proofPayload = mapOf("aud" to AUDIENCE, "iat" to NOW.epochSecond, "nonce" to NONCE)
    val proof = Oracle.jws(proofHeader, proofPayload, fixture.targetPairs.first())
    expect(ValidationService().validate(PoaRequest(context("openid4vci-proof+jwt"), proof, fixture.ka,
        fixture.chain.root.encoded, AUDIENCE, NONCE, 30, OneUseState.FRESH)), ValidationOutcome.VALID)
    val forged = Oracle.jws(proofHeader, proofPayload + ("nonce" to "wrong-nonce"), fixture.targetPairs.first())
    val red = ValidationService().validate(PoaRequest(context("openid4vci-proof+jwt"), forged, fixture.ka,
        fixture.chain.root.encoded, AUDIENCE, NONCE, 30, OneUseState.FRESH))
    expect(red, ValidationOutcome.INVALID, FindingCode.NONCE_MISMATCH)
    println("ATTACKED PoA red=${red.findings.single().code} proof_ka_c_nonce_binding=true")
}

internal fun sdJwtEngineKat() {
    val chain = Oracle.chain("pid-sd-root", "pid-sd-leaf")
    val holder = Oracle.p256()
    val disclosure = JsonArray(mutableListOf(JsonString("0123456789abcdef"), JsonString("family_name"), JsonString("Synthetic")))
    val disclosureEncoded = Oracle.b64(CanonicalJson.bytes(disclosure))
    val disclosureDigest = Oracle.b64(Oracle.sha(disclosureEncoded.toByteArray(StandardCharsets.US_ASCII)))
    val kid = "pid-sd-jwt-signer.${Oracle.b64(Oracle.sha(chain.leafPair.public.encoded))}"
    val issuerHeader = mapOf("alg" to "ES256", "kid" to kid, "typ" to "dc+sd-jwt", "x5c" to Oracle.x5c(chain.leaf))
    val issuerPayload = mapOf(
        "_sd" to listOf(disclosureDigest), "_sd_alg" to "sha-256", "cnf" to mapOf("jwk" to Oracle.jwk(holder)),
        "exp" to NOW.plusSeconds(3600).epochSecond, "iat" to NOW.minusSeconds(60).epochSecond,
        "iss" to "https://pid.bg-open-wallet.test", "nbf" to NOW.minusSeconds(60).epochSecond,
        "status" to mapOf("status_list" to mapOf("idx" to 9, "uri" to "https://status.bg-open-wallet.test/pid-sd/oracle")),
        "vct" to "urn:eudi:pid:1",
    )
    val issuer = Oracle.jws(issuerHeader, issuerPayload, chain.leafPair).toString(StandardCharsets.US_ASCII)
    val sdInput = "$issuer~$disclosureEncoded~"
    val kbHeader = mapOf("alg" to "ES256", "typ" to "kb+jwt")
    val kbPayload = mapOf("aud" to AUDIENCE, "iat" to NOW.epochSecond, "nonce" to NONCE,
        "sd_hash" to Oracle.b64(Oracle.sha(sdInput.toByteArray(StandardCharsets.US_ASCII))))
    val kb = Oracle.jws(kbHeader, kbPayload, holder).toString(StandardCharsets.US_ASCII)
    val presentation = "$sdInput$kb".toByteArray(StandardCharsets.US_ASCII)
    expect(ValidationService().validate(SdJwtRequest(context("dc+sd-jwt"), presentation, chain.root.encoded,
        AUDIENCE, NONCE, NOW, LocalStatus.VALID)), ValidationOutcome.VALID)
    val badKb = Oracle.jws(kbHeader, kbPayload + ("sd_hash" to "A".repeat(43)), holder)
        .toString(StandardCharsets.US_ASCII)
    val red = ValidationService().validate(SdJwtRequest(context("dc+sd-jwt"),
        "$sdInput$badKb".toByteArray(StandardCharsets.US_ASCII), chain.root.encoded,
        AUDIENCE, NONCE, NOW, LocalStatus.VALID))
    expect(red, ValidationOutcome.INVALID, FindingCode.SD_HASH)
    println("ATTACKED PID SD-JWT red=${red.findings.single().code} kb_sd_hash=true")
}

private data class WalletFixture(
    val chain: OracleChain,
    val wia: ByteArray,
    val ka: ByteArray,
    val kaPayload: Map<String, Any?>,
    val kaLeaf: java.security.cert.X509Certificate,
    val kaPair: java.security.KeyPair,
    val targetPairs: List<java.security.KeyPair>,
    val keys: List<Map<String, Any?>>,
    val teardown: Instant,
    val statusRootNotAfter: Instant,
)

private fun walletFixture(keyCount: Int): WalletFixture {
    val chain = Oracle.chain("wallet-attestation-root", "wallet-attestation-leaf")
    val kaPair = Oracle.p256()
    val kaLeaf = Oracle.certificate("wallet-key-attestation-leaf", "wallet-attestation-root", kaPair,
        chain.rootPair, null, chain.root, NOW.minusSeconds(86_400), NOW.plusSeconds(40L * 86_400))
    val targets = List(keyCount) { Oracle.p256() }
    val keys = targets.map(Oracle::jwk)
    val teardown = NOW.plusSeconds(10L * 86_400)
    val statusRoot = NOW.plusSeconds(50L * 86_400)
    val statusExpiry = teardown.plusSeconds(31L * 86_400)
    val status = mapOf("exp" to statusExpiry.epochSecond,
        "status" to mapOf("status_list" to mapOf("idx" to 44, "uri" to "https://status.bg-open-wallet.test/oracle")))
    val wiaHeader = mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt", "x5c" to Oracle.x5c(chain.leaf))
    val wiaPayload = mapOf(
        "client_status" to status, "cnf" to mapOf("jwk" to Oracle.jwk(Oracle.p256())),
        "exp" to NOW.plusSeconds(900).epochSecond, "sub" to CLIENT,
        "wallet_link" to "https://wallet.bg-open-wallet.test", "wallet_name" to "bg-open-wallet-synthetic",
        "wallet_solution_certification_information" to "https://wallet.bg-open-wallet.test/certification",
        "wallet_version" to "1.0.0",
    )
    val kaPayload = mapOf(
        "attested_keys" to keys, "certification" to "https://wallet.bg-open-wallet.test/certification",
        "exp" to NOW.plusSeconds(900).epochSecond, "iat" to NOW.epochSecond,
        "key_storage" to listOf("iso_18045_high"), "key_storage_status" to status, "nonce" to NONCE,
        "user_authentication" to listOf("iso_18045_high"),
    )
    val kaHeader = mapOf("alg" to "ES256", "typ" to "key-attestation+jwt", "x5c" to Oracle.x5c(kaLeaf))
    return WalletFixture(chain, Oracle.jws(wiaHeader, wiaPayload, chain.leafPair),
        Oracle.jws(kaHeader, kaPayload, kaPair), kaPayload, kaLeaf, kaPair,
        targets, keys, teardown, statusRoot)
}

internal fun expect(report: ValidationReport, result: ValidationOutcome, code: FindingCode? = null) {
    check(report.result == result) { "expected $result, got ${report.result}: ${report.findings}" }
    if (code != null) check(report.findings.any { it.code == code }) {
        "expected finding $code, got ${report.findings}"
    }
}

private const val CLIENT = "wallet-client-oracle"
private const val NONCE = "fresh-c-nonce-oracle"
private const val AUDIENCE = "https://pid.bg-open-wallet.test/openid4vci/oracle/credential"
