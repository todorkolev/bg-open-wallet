package bg.openwallet.validationservice

import bg.openwallet.infra.keys.Approval
import bg.openwallet.infra.keys.approvalSigningPayload
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.KeyStatus
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.KeyPair
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

internal fun statusTrustTimeEngineKat() {
    val chain = Oracle.chain("status-root", "status-leaf")
    val kid = "wia-status-signer.${Oracle.b64(Oracle.sha(chain.leafPair.public.encoded))}"
    val header = mapOf("alg" to "ES256", "kid" to kid, "typ" to "statuslist+jwt", "x5c" to Oracle.x5c(chain.leaf))
    val listUri = "https://status.bg-open-wallet.test/wia/oracle"
    val payload = mapOf(
        "exp" to NOW.plusSeconds(2_678_300).epochSecond,
        "iat" to NOW.minusSeconds(100).epochSecond,
        "iss" to "https://status.bg-open-wallet.test",
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to "RUN-ORACLE-STATUS",
        "status_list" to mapOf("bits" to 1, "lst" to Oracle.statusList()),
        "sub" to listUri,
        "ttl" to 900,
    )
    val valid = Oracle.jws(header, payload, chain.leafPair)
    val admittedSpki = chain.leafPair.public.encoded
    val validation = ValidationService()
    fun request(compact: ByteArray = valid, uri: String? = listUri, expectedKid: String = kid,
        signerSpki: ByteArray? = admittedSpki, priorAt: Instant? = null, priorDigest: String? = null,
    ) = StatusTrustTimeRequest(
        context("statuslist+jwt"), compact, chain.root.encoded, expectedKid, "https://status.bg-open-wallet.test",
        "RUN-ORACLE-STATUS", 1, 17, KeyStatus.CURRENT, NOW.minusSeconds(200), NOW.plusSeconds(3600), NOW,
        priorAcceptedIssuedAt = priorAt, priorAcceptedCompactSha256 = priorDigest,
        expectedListUri = uri, statusSignerSpki = signerSpki,
    )

    expect(validation.validate(request()), ValidationOutcome.VALID)
    val catalogue = KeyCatalogue.load(Path.of("infra/key-management/catalogue.json"))
    val makerKey = Oracle.p256()
    val checkerKey = Oracle.p256()
    val broker = TypedKeyBroker(
        "status-validation-test",
        catalogue,
        operatorApprovalKeys = mapOf("maker" to makerKey.public, "checker" to checkerKey.public),
    )
    val brokerBackedValidation = ValidationService(broker)
    expect(brokerBackedValidation.validate(request()), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    val issuer = broker.provisionStaticCatalogue()
    val signer = checkNotNull(catalogue.static("wia-status-signer"))
    val signerIdentity = issuer.issue("spiffe://bg-open-wallet.test/svc-status")
    expect(brokerBackedValidation.validate(request()), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)

    val (brokerKid, brokerSpki) = broker.signingPublicKeys(signer.keyId).entries.single()
    val brokerLeaf = Oracle.certificate("broker-status-leaf", "status-root", KeyPair(publicKey(brokerSpki), null),
        chain.rootPair, null, chain.root)
    val brokerHeader = header + mapOf("kid" to brokerKid, "x5c" to Oracle.x5c(brokerLeaf))
    val brokerInput = listOf(brokerHeader, payload).joinToString(".") { Oracle.b64(CanonicalJson.bytes(Oracle.obj(it))) }
    val signed = broker.sign(signerIdentity, signer.keyId, signer.purpose, signer.domain, brokerInput.toByteArray(Charsets.US_ASCII))
    check(signed.keyVersionId == brokerKid)
    val der = ASN1Sequence.getInstance(signed.signature)
    val raw = (0..1).fold(ByteArray(0)) { bytes, component ->
        bytes + Oracle.fixed32(ASN1Integer.getInstance(der.getObjectAt(component)).value)
    }
    val brokerList = "$brokerInput.${Oracle.b64(Oracle.lowS(raw))}".toByteArray(Charsets.US_ASCII)
    val brokerRequest = request(brokerList, expectedKid = brokerKid, signerSpki = brokerSpki)
    expect(brokerBackedValidation.validate(brokerRequest), ValidationOutcome.VALID)
    val revokeExp = Instant.now().epochSecond + 600L
    fun signRevokeApproval(role: String, subject: String, pair: KeyPair, jti: String): Approval {
        val payload = approvalSigningPayload(
            action = "REVOKE",
            domain = signer.domain,
            keyId = signer.keyId,
            role = role,
            subject = subject,
            runId = "status-validation-test",
            keyVersionId = brokerKid,
            jti = jti,
            expiresAtEpochSecond = revokeExp,
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, revokeExp)
    }
    check(
        broker.revoke(
            signerIdentity,
            signer.keyId,
            signer.domain,
            setOf(
                signRevokeApproval("MAKER", "maker", makerKey, "oracle-revoke-maker-1"),
                signRevokeApproval("CHECKER", "checker", checkerKey, "oracle-revoke-checker-1"),
            ),
        ),
    )
    expect(brokerBackedValidation.validate(brokerRequest), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    val siblingKey = Oracle.p256()
    val siblingLeaf = Oracle.certificate("other-status-leaf", "status-root", siblingKey, chain.rootPair, null, chain.root)
    val siblingList = Oracle.jws(header + ("x5c" to Oracle.x5c(siblingLeaf)), payload, siblingKey)
    expect(validation.validate(request(siblingList)), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    val forgedKid = "wia-status-signer.${"A".repeat(43)}"
    val wrongVersion = Oracle.jws(header + ("kid" to forgedKid), payload, chain.leafPair)
    expect(validation.validate(request(wrongVersion, expectedKid = forgedKid)), ValidationOutcome.INVALID, FindingCode.WRONG_KEY_ID)
    expect(validation.validate(request(wrongVersion)), ValidationOutcome.INVALID, FindingCode.WRONG_KEY_ID)
    expect(validation.validate(request(signerSpki = null)), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    expect(validation.validate(request(uri = null)), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validation.validate(request(uri = "")), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validation.validate(request(uri = "$listUri/other")), ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)
    val compatibility = StatusTrustTimeRequest(
        context("statuslist+jwt"), valid, chain.root.encoded, kid, "https://status.bg-open-wallet.test",
        "RUN-ORACLE-STATUS", 1, 17, KeyStatus.CURRENT, NOW.minusSeconds(200), NOW.plusSeconds(3600), NOW,
    )
    expect(validation.validate(compatibility), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)

    val attacked = Oracle.jws(header + ("jku" to "http://127.0.0.1/steal"), payload, chain.leafPair)
    val red = validation.validate(request(attacked))
    expect(red, ValidationOutcome.INVALID, FindingCode.HEADER_NOT_EXACT)
    val rollback = validation.validate(request(priorAt = NOW.minusSeconds(50), priorDigest = Oracle.shaHex(valid)))
    expect(rollback, ValidationOutcome.INVALID, FindingCode.STATUS_ROLLBACK)
    println("ATTACKED status/trust/time red=${red.findings.single().code} " +
        "rollback=${rollback.findings.single().code} caller_jku_never_fetched=true")
}

internal fun pidStatusListBindingKat() {
    val chain = Oracle.chain("pid-status-root", "pid-status-leaf")
    val kid = "pid-status-signer.${Oracle.b64(Oracle.sha(chain.leafPair.public.encoded))}"
    val header = mapOf("alg" to "ES256", "kid" to kid, "typ" to "statuslist+jwt", "x5c" to Oracle.x5c(chain.leaf))
    val pidEpoch = 7L
    val pidSub = "https://status.bg-open-wallet.test/pid-mdoc/oracle"
    val sdJwtUri = "https://status.bg-open-wallet.test/pid-sd/oracle"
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
    val sdJwtList = Oracle.jws(header, pidPayload + ("sub" to sdJwtUri), chain.leafPair)
    val snapshotSigner = Oracle.p256()
    val snapshotKid = "pid-status-signer.${Oracle.b64(Oracle.sha(snapshotSigner.public.encoded))}"
    val snapshotIssued = NOW.minusSeconds(60)
    val mdocRow = mapOf("compact_jws_sha256" to Oracle.shaHex(pidList), "uri" to pidSub)
    val sdRow = mapOf("compact_jws_sha256" to Oracle.shaHex(sdJwtList), "uri" to sdJwtUri)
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
    val bothFormats = snapshot(listOf(mdocRow), listOf(sdRow))
    fun pidRequest(
        snapshotJws: ByteArray = bothFormats,
        list: ByteArray = pidList,
        uri: String? = pidSub,
        format: PidCredentialFormat? = PidCredentialFormat.MSO_MDOC,
        trustedNow: Instant = NOW,
        signingNotAfter: Instant = NOW.plusSeconds(3_600),
    ): StatusTrustTimeRequest = StatusTrustTimeRequest(
        context("statuslist+jwt"), list, chain.root.encoded, kid,
        "https://status.bg-open-wallet.test", "RUN-ORACLE-STATUS", 2, 17, KeyStatus.CURRENT,
        NOW.minusSeconds(200), signingNotAfter, trustedNow, snapshotJws, snapshotSigner.public.encoded, pidEpoch,
        expectedListUri = uri, expectedCredentialFormat = format, statusSignerSpki = chain.leafPair.public.encoded,
    )
    val validation = ValidationService()
    expect(validation.validate(pidRequest()), ValidationOutcome.VALID)
    expect(validation.validate(pidRequest(list = sdJwtList, uri = sdJwtUri, format = PidCredentialFormat.DC_SD_JWT)),
        ValidationOutcome.VALID)
    expect(validation.validate(pidRequest(list = sdJwtList)), ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)
    expect(validation.validate(pidRequest(format = PidCredentialFormat.DC_SD_JWT)),
        ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    expect(validation.validate(pidRequest(snapshot(listOf(mdocRow + ("uri" to "$pidSub/other")), listOf(sdRow)))),
        ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    expect(validation.validate(pidRequest(snapshot(listOf(mdocRow), listOf(mdocRow, sdRow)))),
        ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    expect(validation.validate(pidRequest(uri = null)), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validation.validate(pidRequest(format = null)), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    val noMdoc = validation.validate(pidRequest(snapshot(emptyList(), listOf(sdRow))))
    expect(noMdoc, ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    val noSdJwt = validation.validate(pidRequest(snapshot(listOf(mdocRow), emptyList())))
    expect(noSdJwt, ValidationOutcome.INVALID, FindingCode.MIXED_STATUS_EPOCH)
    check(noMdoc.findings.single().detail.contains("both mso_mdoc and dc+sd-jwt") &&
        noSdJwt.findings.single().detail.contains("both mso_mdoc and dc+sd-jwt"))
    println("PROOF complete_pid_snapshot=VALID empty_mdoc=${noMdoc.findings.single().code} " +
        "empty_sd_jwt=${noSdJwt.findings.single().code}")

    // KBE-008: statusKeyResolver must also validate the snapshot signer key & status
    val listKey = StatusVerificationKey(chain.leafPair.public.encoded, KeyStatus.CURRENT)
    val snapshotCurrent = StatusVerificationKey(snapshotSigner.public.encoded, KeyStatus.CURRENT)
    val snapshotRetired = StatusVerificationKey(snapshotSigner.public.encoded, KeyStatus.RETIRED_VALIDATION_ONLY)
    val snapshotRevoked = StatusVerificationKey(snapshotSigner.public.encoded, KeyStatus.REVOKED)
    val wrongSpki = StatusVerificationKey(Oracle.p256().public.encoded, KeyStatus.CURRENT)
    fun validateWithResolver(snapshotEntry: StatusVerificationKey?): ValidationOutcome {
        val resolver: (String, String) -> StatusVerificationKey? = { logicalId, keyVersion ->
            when {
                logicalId == "pid-status-signer" && keyVersion == kid -> listKey
                logicalId == "pid-status-signer" && keyVersion == snapshotKid -> snapshotEntry
                else -> null
            }
        }
        return try {
            StatusTrustTimeEngine.validate(pidRequest(), Budget(), resolver)
            ValidationOutcome.VALID
        } catch (failure: Refusal) {
            check(failure.code == FindingCode.WRONG_KEY) { "expected WRONG_KEY, got ${failure.code}" }
            mapValidation(failure.observation)
        }
    }
    check(validateWithResolver(snapshotCurrent) == ValidationOutcome.VALID)
    check(validateWithResolver(snapshotRetired) == ValidationOutcome.VALID)
    check(validateWithResolver(null) == ValidationOutcome.INDETERMINATE)
    check(validateWithResolver(snapshotRevoked) == ValidationOutcome.INVALID)
    check(validateWithResolver(wrongSpki) == ValidationOutcome.INVALID)

    // KBE-010: final teardown tombstone snapshots use 31-day (2_678_400s) lifetime
    fun snapshotWithLifetime(lifetimeSeconds: Long): ByteArray = Oracle.jws(
        mapOf("alg" to "ES256", "kid" to snapshotKid,
            "typ" to "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"),
        mapOf(
            "expires_at" to snapshotIssued.plusSeconds(lifetimeSeconds).toString(),
            "issued_at" to snapshotIssued.toString(),
            "pid_mdoc_lists" to listOf(mdocRow),
            "pid_sd_jwt_vc_lists" to listOf(sdRow),
            "previous_digest" to "7".padStart(64, '0'),
            "profile_id" to "onboarding-synthetic-v1",
            "run_id" to "RUN-ORACLE-STATUS",
            "sequence" to pidEpoch,
        ), snapshotSigner,
    )
    expect(validation.validate(pidRequest(snapshotJws = snapshotWithLifetime(2_678_400))), ValidationOutcome.VALID)
    expect(validation.validate(pidRequest(
        snapshotJws = snapshotWithLifetime(2_678_400),
        trustedNow = snapshotIssued.plusSeconds(10 * 86_400),
        signingNotAfter = snapshotIssued.plusSeconds(31 * 86_400),
    )), ValidationOutcome.VALID)
    expect(validation.validate(pidRequest(
        snapshotJws = snapshotWithLifetime(2_678_400),
        trustedNow = snapshotIssued.plusSeconds(2_678_400),
        signingNotAfter = snapshotIssued.plusSeconds(32 * 86_400),
    )), ValidationOutcome.INVALID, FindingCode.EXPIRED)
    expect(validation.validate(pidRequest(snapshotJws = snapshotWithLifetime(172_800))),
        ValidationOutcome.INVALID, FindingCode.EXPIRED)
}

internal fun wiaKaEngineKat() {
    val fixture = walletFixture(1)
    val validation = ValidationService()
    fun validate(wia: ByteArray = fixture.wia, ka: ByteArray = fixture.ka, useState: OneUseState = OneUseState.FRESH,
        trust: WalletAttestationSignerTrust? = fixture.signerTrust,
    ) = validation.validate(WiaKaRequest(
        context("wia-ka-v1"), wia, ka, fixture.chain.root.encoded, CLIENT, NONCE,
        NOW.plusSeconds(86_400), fixture.teardown, fixture.statusRootNotAfter, 1, useState, trust,
    ))
    fun sign(typ: String, payload: Map<String, Any?>, signer: KeyPair, leaf: X509Certificate) =
        Oracle.jws(mapOf("alg" to "ES256", "typ" to typ, "x5c" to Oracle.x5c(leaf)), payload, signer)

    expect(validate(), ValidationOutcome.VALID)
    expect(validate(trust = null), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    val unavailableReplayState = validate(useState = OneUseState.UNKNOWN)
    expect(unavailableReplayState, ValidationOutcome.INDETERMINATE, FindingCode.REPLAYED)
    val noHyphen = sign("keyattestation+jwt", fixture.kaPayload, fixture.kaPair, fixture.kaLeaf)
    val red = validate(ka = noHyphen)
    expect(red, ValidationOutcome.INVALID, FindingCode.WRONG_TYPE)

    val chain = fixture.chain
    val unrelatedKey = Oracle.p256()
    val unrelatedLeaf = Oracle.certificate("wallet-unrelated-leaf", "wallet-attestation-root",
        unrelatedKey, chain.rootPair, null, chain.root)
    val unrelatedWia = sign("oauth-client-attestation+jwt", fixture.wiaPayload, unrelatedKey, unrelatedLeaf)
    val unrelatedKa = sign("key-attestation+jwt", fixture.kaPayload, unrelatedKey, unrelatedLeaf)
    expect(validate(wia = unrelatedWia), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(validate(ka = unrelatedKa), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)

    val swappedWia = sign("oauth-client-attestation+jwt", fixture.wiaPayload, fixture.kaPair, fixture.kaLeaf)
    val swappedKa = sign("key-attestation+jwt", fixture.kaPayload, chain.leafPair, chain.leaf)
    expect(validate(wia = swappedWia, ka = swappedKa), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(validate(ka = swappedKa), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    check(runCatching {
        WalletAttestationSignerTrust(listOf(chain.leafPair.public.encoded), listOf(chain.leafPair.public.encoded))
    }.exceptionOrNull() is IllegalArgumentException)

    // L-2 regression: negative status_list idx and blank status_list uri must be rejected on both WIA and KA
    val statusExp = fixture.teardown.plusSeconds(31L * 86_400).epochSecond
    val negIdxStatus = mapOf("exp" to statusExp, "status" to mapOf("status_list" to mapOf("idx" to -1, "uri" to "https://status.bg-open-wallet.test/oracle")))
    val blankUriStatus = mapOf("exp" to statusExp, "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to "   ")))
    val negIdxWia = sign("oauth-client-attestation+jwt", fixture.wiaPayload + mapOf("client_status" to negIdxStatus), chain.leafPair, chain.leaf)
    val blankUriWia = sign("oauth-client-attestation+jwt", fixture.wiaPayload + mapOf("client_status" to blankUriStatus), chain.leafPair, chain.leaf)
    val negIdxKa = sign("key-attestation+jwt", fixture.kaPayload + mapOf("key_storage_status" to negIdxStatus), fixture.kaPair, fixture.kaLeaf)
    val blankUriKa = sign("key-attestation+jwt", fixture.kaPayload + mapOf("key_storage_status" to blankUriStatus), fixture.kaPair, fixture.kaLeaf)
    expect(validate(wia = negIdxWia), ValidationOutcome.INVALID, FindingCode.STATUS_LIST_PROFILE)
    expect(validate(wia = blankUriWia), ValidationOutcome.INVALID, FindingCode.STATUS_LIST_PROFILE)
    expect(validate(ka = negIdxKa), ValidationOutcome.INVALID, FindingCode.STATUS_LIST_PROFILE)
    expect(validate(ka = blankUriKa), ValidationOutcome.INVALID, FindingCode.STATUS_LIST_PROFILE)

    keyAssurancePolicyKat(fixture)
    println("ATTACKED WIA/KA red=${red.findings.single().code} no_hyphen_ts3_erratum=true " +
        "indeterminate=${unavailableReplayState.findings.single().observation}")
}

private fun keyAssurancePolicyKat(fixture: WalletFixture) {
    fun kaWithAssurance(keyStorage: List<String>, userAuthentication: List<String> = keyStorage): ByteArray =
        Oracle.jws(
            mapOf("alg" to "ES256", "typ" to "key-attestation+jwt", "x5c" to Oracle.x5c(fixture.kaLeaf)),
            fixture.kaPayload + mapOf(
                "key_storage" to keyStorage,
                "user_authentication" to userAuthentication,
            ),
            fixture.kaPair,
        )

    fun validateWith(service: ValidationService, ka: ByteArray): ValidationReport =
        service.validate(WiaKaRequest(
            context("wia-ka-v1"), fixture.wia, ka, fixture.chain.root.encoded, CLIENT, NONCE,
            NOW.plusSeconds(86_400), fixture.teardown, fixture.statusRootNotAfter, 1, OneUseState.FRESH, fixture.signerTrust,
        ))

    val basicKa = kaWithAssurance(listOf("iso_18045_basic"))
    val enhancedBasicKa = kaWithAssurance(listOf("iso_18045_enhanced-basic"))
    val moderateKa = kaWithAssurance(listOf("iso_18045_moderate"))
    val highKa = kaWithAssurance(listOf("iso_18045_high"))
    val unknownKa = kaWithAssurance(listOf("unknown"))
    val emptyKa = kaWithAssurance(emptyList())
    val multiKa = kaWithAssurance(listOf("iso_18045_moderate", "iso_18045_high"))
    val mixedHighModerateKa = kaWithAssurance(listOf("iso_18045_high"), listOf("iso_18045_moderate"))
    val mixedModerateEnhancedKa = kaWithAssurance(listOf("iso_18045_moderate"), listOf("iso_18045_enhanced-basic"))
    val mixedEnhancedModerateKa = kaWithAssurance(listOf("iso_18045_enhanced-basic"), listOf("iso_18045_moderate"))

    // Production StrongBox / Secure Enclave policy: MODERATE accepts moderate and high, rejects lower/unknown/malformed.
    val moderatePolicy = ValidationService(MinimumKeyAssurance.MODERATE)
    expect(validateWith(moderatePolicy, moderateKa), ValidationOutcome.VALID)
    expect(validateWith(moderatePolicy, highKa), ValidationOutcome.VALID)
    expect(validateWith(moderatePolicy, mixedHighModerateKa), ValidationOutcome.VALID)
    expect(validateWith(moderatePolicy, enhancedBasicKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, basicKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, unknownKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, emptyKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, multiKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, mixedModerateEnhancedKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(moderatePolicy, mixedEnhancedModerateKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)

    // TEE policy: ENHANCED_BASIC accepts enhanced-basic, moderate, high; rejects basic and unknown.
    val enhancedBasicPolicy = ValidationService(MinimumKeyAssurance.ENHANCED_BASIC)
    expect(validateWith(enhancedBasicPolicy, enhancedBasicKa), ValidationOutcome.VALID)
    expect(validateWith(enhancedBasicPolicy, moderateKa), ValidationOutcome.VALID)
    expect(validateWith(enhancedBasicPolicy, highKa), ValidationOutcome.VALID)
    expect(validateWith(enhancedBasicPolicy, basicKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(enhancedBasicPolicy, unknownKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)

    // Default / certified Remote HSM WSCD policy: HIGH accepts ONLY iso_18045_high.
    for (highPolicy in listOf(ValidationService(), ValidationService(MinimumKeyAssurance.HIGH))) {
        expect(validateWith(highPolicy, highKa), ValidationOutcome.VALID)
        expect(validateWith(highPolicy, moderateKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
        expect(validateWith(highPolicy, enhancedBasicKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
        expect(validateWith(highPolicy, basicKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
        expect(validateWith(highPolicy, mixedHighModerateKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    }

    // BASIC policy accepts all valid ISO 18045 levels and still rejects unknown/empty/multi-element arrays.
    val basicPolicy = ValidationService(MinimumKeyAssurance.BASIC)
    expect(validateWith(basicPolicy, basicKa), ValidationOutcome.VALID)
    expect(validateWith(basicPolicy, enhancedBasicKa), ValidationOutcome.VALID)
    expect(validateWith(basicPolicy, moderateKa), ValidationOutcome.VALID)
    expect(validateWith(basicPolicy, highKa), ValidationOutcome.VALID)
    expect(validateWith(basicPolicy, unknownKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(basicPolicy, emptyKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(validateWith(basicPolicy, multiKa), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)

    // PoA engine also enforces the configured minimum key assurance policy.
    val poaFixture = walletFixture(30)
    fun poaRequestWith(level: String): PoaRequest {
        val ka = Oracle.jws(
            mapOf("alg" to "ES256", "typ" to "key-attestation+jwt", "x5c" to Oracle.x5c(poaFixture.kaLeaf)),
            poaFixture.kaPayload + mapOf("key_storage" to listOf(level), "user_authentication" to listOf(level)),
            poaFixture.kaPair,
        )
        val proofHeader = mapOf(
            "alg" to "ES256", "jwk" to poaFixture.keys.first(),
            "key_attestation" to ka.toString(StandardCharsets.US_ASCII),
            "typ" to "openid4vci-proof+jwt",
        )
        val proof = Oracle.jws(proofHeader, mapOf("aud" to AUDIENCE, "iat" to NOW.epochSecond, "nonce" to NONCE),
            poaFixture.targetPairs.first())
        return PoaRequest(context("openid4vci-proof+jwt"), proof, ka, poaFixture.chain.root.encoded,
            AUDIENCE, NONCE, 30, OneUseState.FRESH, poaFixture.signerTrust)
    }
    expect(moderatePolicy.validate(poaRequestWith("iso_18045_moderate")), ValidationOutcome.VALID)
    expect(moderatePolicy.validate(poaRequestWith("iso_18045_high")), ValidationOutcome.VALID)
    expect(moderatePolicy.validate(poaRequestWith("iso_18045_enhanced-basic")), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(ValidationService().validate(poaRequestWith("iso_18045_moderate")), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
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
        fixture.chain.root.encoded, AUDIENCE, NONCE, 30, OneUseState.FRESH, fixture.signerTrust)), ValidationOutcome.VALID)
    val forged = Oracle.jws(proofHeader, proofPayload + ("nonce" to "wrong-nonce"), fixture.targetPairs.first())
    val red = ValidationService().validate(PoaRequest(context("openid4vci-proof+jwt"), forged, fixture.ka,
        fixture.chain.root.encoded, AUDIENCE, NONCE, 30, OneUseState.FRESH, fixture.signerTrust))
    expect(red, ValidationOutcome.INVALID, FindingCode.NONCE_MISMATCH)

    // MEDIUM-9: PoA engine MUST strictly validate KA key_storage_status (idx < 0, expired, non-object)
    fun poaWithKeyStorageStatus(statusOverride: Any): PoaRequest {
        val badKa = Oracle.jws(
            mapOf("alg" to "ES256", "typ" to "key-attestation+jwt", "x5c" to Oracle.x5c(fixture.kaLeaf)),
            fixture.kaPayload + mapOf("key_storage_status" to statusOverride),
            fixture.kaPair,
        )
        val hdr = mapOf(
            "alg" to "ES256", "jwk" to fixture.keys.first(),
            "key_attestation" to badKa.toString(StandardCharsets.US_ASCII),
            "typ" to "openid4vci-proof+jwt",
        )
        val p = Oracle.jws(hdr, proofPayload, fixture.targetPairs.first())
        return PoaRequest(
            context("openid4vci-proof+jwt"), p, badKa, fixture.chain.root.encoded,
            AUDIENCE, NONCE, 30, OneUseState.FRESH, fixture.signerTrust,
        )
    }
    val validStatusExp = fixture.teardown.plusSeconds(31L * 86_400).epochSecond
    expect(
        ValidationService().validate(
            poaWithKeyStorageStatus(
                mapOf("exp" to validStatusExp, "status" to mapOf("status_list" to mapOf("idx" to -1, "uri" to "https://status.bg-open-wallet.test/oracle"))),
            ),
        ),
        ValidationOutcome.INVALID,
        FindingCode.STATUS_LIST_PROFILE,
    )
    expect(
        ValidationService().validate(
            poaWithKeyStorageStatus(
                mapOf("exp" to NOW.minusSeconds(1).epochSecond, "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to "https://status.bg-open-wallet.test/oracle"))),
            ),
        ),
        ValidationOutcome.INVALID,
        FindingCode.STATUS_REFERENCE_EXPIRY,
    )
    expect(
        ValidationService().validate(poaWithKeyStorageStatus("not-an-object")),
        ValidationOutcome.INVALID,
        FindingCode.MALFORMED_ENCODING,
    )

    println("ATTACKED PoA red=${red.findings.single().code} proof_ka_c_nonce_binding=true")
}

internal fun sdJwtEngineKat() {
    val chain = Oracle.chain("pid-sd-root", "pid-sd-leaf")
    val trust = PidSdJwtIssuerTrust(PID_ISSUER, listOf(chain.leafPair.public.encoded))
    fun validate(presentation: ByteArray) = ValidationService().validate(SdJwtRequest(
        context("dc+sd-jwt"), presentation, chain.root.encoded, AUDIENCE, NONCE, NOW, LocalStatus.VALID, trust,
    ))
    expect(validate(pidSdJwtPresentation(chain.leafPair, chain.leaf)), ValidationOutcome.VALID)
    expect(validate(pidSdJwtPresentation(chain.leafPair, chain.leaf, invalidSdHash = true)),
        ValidationOutcome.INVALID, FindingCode.SD_HASH)
}

internal fun pidSdJwtSignerAndPathKat() {
    val trusted = Oracle.chain("pid-root", "pid-sd-jwt-signer", rootPathLen = 1)
    val siblingKey = Oracle.p256()
    val sibling = Oracle.certificate("pid-mdoc-signer", "pid-root", siblingKey, trusted.rootPair, null, trusted.root)
    val unusedPin = Oracle.p256().public.encoded
    val signerPin = trusted.leafPair.public.encoded
    val trust = PidSdJwtIssuerTrust(PID_ISSUER, listOf(unusedPin, signerPin))
    signerPin.fill(0)
    val configuredValidator = ValidationService(trust)
    val genuinePresentation = pidSdJwtPresentation(trusted.leafPair, trusted.leaf)
    fun request(presentation: ByteArray, root: X509Certificate = trusted.root, requestTrust: PidSdJwtIssuerTrust? = null) =
        SdJwtRequest(context("dc+sd-jwt"), presentation, root.encoded, AUDIENCE, NONCE, NOW, LocalStatus.VALID, requestTrust)

    expect(configuredValidator.validate(request(genuinePresentation)), ValidationOutcome.VALID)
    val equivalent = PidSdJwtIssuerTrust(PID_ISSUER, listOf(trusted.leafPair.public.encoded, unusedPin))
    expect(configuredValidator.validate(request(genuinePresentation, requestTrust = equivalent)), ValidationOutcome.VALID)
    val broader = PidSdJwtIssuerTrust(PID_ISSUER, listOf(unusedPin, siblingKey.public.encoded, trusted.leafPair.public.encoded))
    val siblingPresentation = pidSdJwtPresentation(siblingKey, sibling)
    expect(ValidationService().validate(request(siblingPresentation, requestTrust = broader)), ValidationOutcome.VALID)
    expect(configuredValidator.validate(request(siblingPresentation, requestTrust = broader)),
        ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(configuredValidator.validate(request(genuinePresentation, requestTrust = broader)),
        ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    val wrongIssuer = PidSdJwtIssuerTrust("https://other-issuer.bg-open-wallet.test", listOf(unusedPin, trusted.leafPair.public.encoded))
    expect(configuredValidator.validate(request(genuinePresentation, requestTrust = wrongIssuer)),
        ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(ValidationService().validate(request(genuinePresentation)), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(siblingKey, sibling))),
        ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, trusted.leaf,
        issuerIdentity = "https://other-issuer.bg-open-wallet.test"))),
        ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)

    val intermediateKey = Oracle.p256()
    val intermediate = Oracle.certificate("pid-intermediate", "pid-root", intermediateKey, trusted.rootPair, 0, trusted.root)
    val leaf = Oracle.certificate("pid-sd-jwt-signer", "pid-intermediate", trusted.leafPair, intermediateKey, null, intermediate)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, leaf, intermediate))),
        ValidationOutcome.VALID)

    val nonCaIntermediate = Oracle.certificate("pid-intermediate", "pid-root", intermediateKey, trusted.rootPair,
        null, trusted.root)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, leaf, nonCaIntermediate))),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)

    val constrainedRoot = Oracle.certificate("pid-root", "pid-root", trusted.rootPair, trusted.rootPair, 0)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, leaf, intermediate), constrainedRoot)),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)
    val nonCaRoot = Oracle.certificate("pid-root", "pid-root", trusted.rootPair, trusted.rootPair, null)
    expect(configuredValidator.validate(request(genuinePresentation, nonCaRoot)),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)

    val subCaKey = Oracle.p256()
    val subCa = Oracle.certificate("pid-subordinate-ca", "pid-intermediate", subCaKey, intermediateKey, 0, intermediate)
    val subLeaf = Oracle.certificate("pid-sd-jwt-signer", "pid-subordinate-ca", trusted.leafPair, subCaKey, null, subCa)
    val rootAllowingTwoCas = Oracle.certificate("pid-root", "pid-root", trusted.rootPair, trusted.rootPair, 2)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, subLeaf, subCa, intermediate),
        rootAllowingTwoCas)), ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)

    val caSigner = Oracle.certificate("pid-sd-jwt-signer", "pid-root", trusted.leafPair, trusted.rootPair, 0, trusted.root)
    expect(configuredValidator.validate(request(pidSdJwtPresentation(trusted.leafPair, caSigner))),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)
}

private fun pidSdJwtPresentation(
    signer: KeyPair,
    vararg chain: X509Certificate,
    issuerIdentity: String = PID_ISSUER,
    invalidSdHash: Boolean = false,
): ByteArray {
    val holder = Oracle.p256()
    val disclosure = JsonArray(mutableListOf(JsonString("0123456789abcdef"), JsonString("family_name"), JsonString("Synthetic")))
    val disclosureEncoded = Oracle.b64(CanonicalJson.bytes(disclosure))
    val disclosureDigest = Oracle.b64(Oracle.sha(disclosureEncoded.toByteArray(StandardCharsets.US_ASCII)))
    val kid = "pid-sd-jwt-signer.${Oracle.b64(Oracle.sha(signer.public.encoded))}"
    val issuerHeader = mapOf("alg" to "ES256", "kid" to kid, "typ" to "dc+sd-jwt", "x5c" to Oracle.x5c(*chain))
    val issuerPayload = mapOf(
        "_sd" to listOf(disclosureDigest), "_sd_alg" to "sha-256", "cnf" to mapOf("jwk" to Oracle.jwk(holder)),
        "exp" to NOW.plusSeconds(3600).epochSecond, "iat" to NOW.minusSeconds(60).epochSecond,
        "iss" to issuerIdentity, "nbf" to NOW.minusSeconds(60).epochSecond,
        "status" to mapOf("status_list" to mapOf("idx" to 9, "uri" to "https://status.bg-open-wallet.test/pid-sd/oracle")),
        "vct" to "urn:eudi:pid:1",
    )
    val issuer = Oracle.jws(issuerHeader, issuerPayload, signer).toString(StandardCharsets.US_ASCII)
    val sdInput = "$issuer~$disclosureEncoded~"
    val kbHeader = mapOf("alg" to "ES256", "typ" to "kb+jwt")
    val sdHash = if (invalidSdHash) "A".repeat(43) else Oracle.b64(Oracle.sha(sdInput.toByteArray(StandardCharsets.US_ASCII)))
    val kbPayload = mapOf("aud" to AUDIENCE, "iat" to NOW.epochSecond, "nonce" to NONCE, "sd_hash" to sdHash)
    val kb = Oracle.jws(kbHeader, kbPayload, holder).toString(StandardCharsets.US_ASCII)
    return "$sdInput$kb".toByteArray(StandardCharsets.US_ASCII)
}

internal data class WalletFixture(
    val chain: OracleChain,
    val wia: ByteArray,
    val ka: ByteArray,
    val wiaPayload: Map<String, Any?>,
    val kaPayload: Map<String, Any?>,
    val kaLeaf: java.security.cert.X509Certificate,
    val kaPair: java.security.KeyPair,
    val targetPairs: List<java.security.KeyPair>,
    val keys: List<Map<String, Any?>>,
    val teardown: Instant,
    val statusRootNotAfter: Instant,
) {
    val signerTrust = WalletAttestationSignerTrust(listOf(chain.leafPair.public.encoded), listOf(kaPair.public.encoded))
}

internal fun walletFixture(keyCount: Int): WalletFixture {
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
        Oracle.jws(kaHeader, kaPayload, kaPair), wiaPayload, kaPayload, kaLeaf, kaPair,
        targets, keys, teardown, statusRoot)
}

internal fun expect(report: ValidationReport, result: ValidationOutcome, code: FindingCode? = null) {
    check(report.result == result) { "expected $result, got ${report.result}: ${report.findings}" }
    if (code != null) check(report.findings.any { it.code == code }) {
        "expected finding $code, got ${report.findings}"
    }
}

internal const val CLIENT = "wallet-client-oracle"
internal const val NONCE = "fresh-c-nonce-oracle"
private const val AUDIENCE = "https://pid.bg-open-wallet.test/openid4vci/oracle/credential"
private const val PID_ISSUER = "https://pid.bg-open-wallet.test"
