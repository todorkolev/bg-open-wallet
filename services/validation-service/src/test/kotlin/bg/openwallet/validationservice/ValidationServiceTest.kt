package bg.openwallet.validationservice

import bg.openwallet.infra.evidence.EvidenceBatchClass
import bg.openwallet.infra.keys.CanonicalJson
import java.security.Signature
import java.time.Instant
import java.util.Base64

private data class Regression(val name: String, val body: () -> Unit)

private val regressions = listOf(
    Regression("outcome-mapper") { outcomeMapper() },
    Regression("typed-public-surface") { typedPublicSurface() },
    Regression("d4-before-parse") { d4BeforeParse() },
    Regression("d4-entire-pdf") { d4EntirePdf() },
    Regression("unknown-profile") { unknownProfile() },
    Regression("strict-policy-tuple") { strictPolicyTuple() },
    Regression("disabled-capabilities") { disabledCapabilities() },
    Regression("boundary-negative-matrix") { boundaryNegativeMatrix() },
    Regression("dsse-primitive") { dssePrimitiveKat() },
    Regression("exact-nist-curve-parameters") { exactNistCurveParametersKat() },
    Regression("ec-on-curve-and-verify-bounds") { ecOnCurveAndVerifyBoundsKat() },
    Regression("status-trust-time-engine") { statusTrustTimeEngineKat() },
    Regression("pid-status-list-binding") { pidStatusListBindingKat() },
    Regression("wia-ka-engine") { wiaKaEngineKat() },
    Regression("poa-engine") { poaEngineKat() },
    Regression("sd-jwt-engine") { sdJwtEngineKat() },
    Regression("pid-sd-jwt-signer-and-path") { pidSdJwtSignerAndPathKat() },
    Regression("mdoc-engine") { mdocEngineKat() },
    Regression("mdoc-credential-status-binding") { mdocStatusBindingKat() },
    Regression("mdoc-crl-rollback") { mdocCrlRollbackKat() },
    Regression("mdoc-ds-digital-signature") { mdocEnforcementKat("ds-digital-signature") },
    Regression("mdoc-iaca-key-cert-sign") { mdocEnforcementKat("iaca-key-cert-sign") },
    Regression("mdoc-self-signed-anchor") { mdocEnforcementKat("self-signed-anchor") },
    Regression("mdoc-aki-ski-equality") { mdocEnforcementKat("aki-ski-equality") },
    Regression("mdoc-certificate-intervals") { mdocEnforcementKat("certificate-intervals") },
    Regression("mdoc-pkix-critical-extension") { mdocEnforcementKat("pkix-critical-extension") },
    Regression("mdoc-x5chain-exact-leaf") { mdocEnforcementKat("x5chain-exact-leaf") },
    Regression("mdoc-exact-ds-iaca-path") { mdocEnforcementKat("exact-ds-iaca-path") },
    Regression("mdoc-issuer-auth-algorithm") { mdocEnforcementKat("issuer-auth-algorithm") },
    Regression("mdoc-issuer-auth-signature") { mdocEnforcementKat("issuer-auth-signature") },
    Regression("mdoc-tag24-mso") { mdocEnforcementKat("tag24-mso") },
    Regression("mdoc-stale-ds-crl") { mdocEnforcementKat("stale-ds-crl") },
    Regression("mdoc-revoked-ds-crl") { mdocEnforcementKat("revoked-ds-crl") },
    Regression("pades-engine") { padesEngineKat() },
    Regression("pades-duplicate-and-multivalued-signed-attributes") { padesDuplicateAndMultivaluedAttributesKat() },
    Regression("crl-heads-critical-extensions-and-capacity") { crlHeadsCriticalExtensionsAndCapacityKat() },
    Regression("isolated-age-worker-cleanup") { isolatedAgeWorkerCleanupKat() },
    Regression("release-transparency-engine") { releaseEngineKat() },
) + (scaTests + ageTests + longfellowNativeTests + extendedCredentialTests + launcherTests).map { (name, test) -> Regression(name, test) }

fun main(arguments: Array<String>) {
    val selected = arguments.dropWhile { it != "--test" }.drop(1).firstOrNull()
    val tests = if (selected == null) regressions else regressions.filter { it.name == selected }
    check(tests.isNotEmpty()) { "unknown test: $selected" }
    tests.forEach { test ->
        test.body()
        println("PASS ${test.name}")
    }
    println("SVC-VAL tests passed: ${tests.size}")
}

private fun outcomeMapper() {
    val expected = mapOf(
        ValidationOutcome.VALID to setOf(ValidationObservation.SUCCESS),
        ValidationOutcome.INVALID to setOf(
            ValidationObservation.SYNTAX_INVALID, ValidationObservation.SIGNATURE_INVALID,
            ValidationObservation.CHAIN_INVALID, ValidationObservation.TIME_INVALID,
            ValidationObservation.STATUS_INVALID, ValidationObservation.BINDING_INVALID,
            ValidationObservation.POLICY_INVALID, ValidationObservation.REVOKED,
        ),
        ValidationOutcome.INDETERMINATE to setOf(
            ValidationObservation.TRUST_UNKNOWN, ValidationObservation.STATUS_UNKNOWN,
            ValidationObservation.TIME_UNCERTAIN, ValidationObservation.DEPENDENCY_FAILURE,
            ValidationObservation.STALE, ValidationObservation.WARNING,
        ),
        ValidationOutcome.UNSUPPORTED to ValidationObservation.entries.filter {
            it.name.startsWith("UNSUPPORTED_")
        }.toSet(),
    )
    check(ValidationObservation.entries.groupBy(::mapValidation).mapValues { it.value.toSet() } == expected)
}

private fun typedPublicSurface() {
    val facadeMethods = ValidationService::class.java.declaredMethods.filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }
    check(facadeMethods.single().name == "validate")
    check(facadeMethods.single().returnType == ValidationReport::class.java)
    val requestTypes = ValidationRequest::class.java.permittedSubclasses.toList()
    check(requestTypes.size == 10)
    check((listOf(ValidationService::class.java) + requestTypes).flatMap { it.declaredMethods.toList() }
        .none { it.returnType == Boolean::class.javaPrimitiveType })
    val source = java.io.File("services/validation-service/src/main/kotlin").walkTopDown()
        .filter { it.isFile }.joinToString("\n") { it.readText() }
    check(listOf("java.net.URL", "HttpClient", "WebClient", "ktor.client", "Repository", "DataSource",
        "reportSigner", "reportStore").none(source::contains))
    println("PROOF no Boolean facade, caller URL client, report persistence, reusable report cache or signer surface")
}

private fun d4BeforeParse() {
    val report = ValidationService().validate(SdJwtRequest(
        context(), "{\"private_key\":\"D4\"}".toByteArray(), byteArrayOf(1), "aud", "nonce",
        NOW, LocalStatus.VALID,
    ))
    check(report.result == ValidationOutcome.INVALID)
    check(report.findings.single().code == FindingCode.D4_SECRET_PROHIBITED)
    println("PROOF hostile malformed D4 input stopped at pre-parse finding=${report.findings.single().code}")
}

private fun d4EntirePdf() {
    val service = ValidationService()
    val marker = "-----BEGIN EC PRIVATE KEY-----".toByteArray(Charsets.US_ASCII)
    fun pdf(size: Int, offset: Int): PadesRequest = PadesRequest(
        context("PAdES-B-B"), ByteArray(size).also { marker.copyInto(it, offset) },
        ByteArray(0), ByteArray(0), NOW,
    )
    for (offset in listOf(Limits.PDF - marker.size, 24 * 65_536 - 6)) {
        expect(service.validate(pdf(Limits.PDF, offset)), ValidationOutcome.INVALID, FindingCode.D4_SECRET_PROHIBITED)
    }
    expect(service.validate(pdf(Limits.PDF + 1, 0)), ValidationOutcome.INVALID, FindingCode.INPUT_OVERSIZE)
}

private fun strictPolicyTuple() {
    val service = ValidationService()
    val admitted = context("dc+sd-jwt")
    fun validate(context: ValidationContext) = service.validate(
        SdJwtRequest(context, byteArrayOf(1), byteArrayOf(1), "aud", "nonce", NOW, LocalStatus.VALID),
    )
    val baseline = validate(admitted)
    expect(baseline, ValidationOutcome.INVALID, FindingCode.MALFORMED_ENCODING)
    check(baseline.profileId == admitted.profileId && baseline.profileVersion == admitted.profileVersion &&
        baseline.policyId == admitted.policyId && baseline.policyVersion == admitted.policyVersion)
    for (unknown in listOf(
        admitted.copy(profileVersion = "unknown"), admitted.copy(policyId = "unknown"),
        admitted.copy(policyVersion = "unknown"), admitted.copy(profileVersion = "1"),
        admitted.copy(profileVersion = "1", policyId = "synthetic-device-signing-policy-v1", policyVersion = "1"),
    )) {
        val refusal = validate(unknown)
        expect(refusal, ValidationOutcome.UNSUPPORTED, FindingCode.WRONG_PROFILE)
        check(listOf(refusal.profileId, refusal.profileVersion, refusal.policyId, refusal.policyVersion).all { it == null })
    }
}

private fun unknownProfile() {
    val report = ValidationService().validate(UnsupportedRequest(
        context(profile = "unknown-local-profile-v9"), DisabledCapability.QES,
    ))
    check(report.result == ValidationOutcome.UNSUPPORTED)
    check(report.findings.single().code == FindingCode.UNKNOWN_LOCAL_PROFILE)
}

private fun disabledCapabilities() {
    DisabledCapability.entries.forEach { capability ->
        val report = ValidationService().validate(UnsupportedRequest(context(), capability))
        check(report.result == ValidationOutcome.UNSUPPORTED)
        check(report.findings.single().code == FindingCode.QUALIFIED_CAPABILITY_DISABLED)
        check(report.findings.single().detail.contains("no certification"))
    }
    println("PROOF QES/qseal/qualified timestamp/preservation/ZKP/payment/representation all typed UNSUPPORTED")
}

private fun boundaryNegativeMatrix() {
    val malformed = ValidationService().validate(SdJwtRequest(
        context("dc+sd-jwt"), "not-a-compact-or-disclosure".toByteArray(), byteArrayOf(1),
        "aud", "nonce", NOW, LocalStatus.VALID,
    ))
    expect(malformed, ValidationOutcome.INVALID, FindingCode.MALFORMED_ENCODING)

    val oversize = ValidationService().validate(SdJwtRequest(
        context("dc+sd-jwt"), ByteArray(Limits.MDOC + 1) { 'A'.code.toByte() }, byteArrayOf(1),
        "aud", "nonce", NOW, LocalStatus.VALID,
    ))
    expect(oversize, ValidationOutcome.INVALID, FindingCode.INPUT_OVERSIZE)

    val coseRepackagedAsSdJwt = byteArrayOf(0xd2.toByte(), 0x84.toByte(), 0x40, 0xa0.toByte(), 0x40, 0x40)
    val crossFormat = ValidationService().validate(SdJwtRequest(
        context("dc+sd-jwt"), coseRepackagedAsSdJwt, byteArrayOf(1), "aud", "nonce", NOW,
        LocalStatus.VALID,
    ))
    expect(crossFormat, ValidationOutcome.INVALID, FindingCode.MALFORMED_ENCODING)

    val timeout = try {
        Budget(System.nanoTime() - Limits.CPU.plusSeconds(1).toNanos()).check()
        error("expired CPU budget accepted")
    } catch (refusal: Refusal) {
        refusal
    }
    check(timeout.code == FindingCode.INPUT_TIMEOUT &&
        mapValidation(timeout.observation) == ValidationOutcome.INDETERMINATE)

    val callerOwned = "not-a-jws".toByteArray()
    val snapshotRequest = SdJwtRequest(context("dc+sd-jwt"), callerOwned, byteArrayOf(1),
        "aud", "nonce", NOW, LocalStatus.VALID)
    "{\"private_key\":\"D4\"}".toByteArray().copyInto(callerOwned, endIndex = callerOwned.size)
    val snapshotResult = ValidationService().validate(snapshotRequest)
    check(snapshotResult.findings.none { it.code == FindingCode.D4_SECRET_PROHIBITED })
    println("PROOF matrix malformed=${malformed.findings.single().code} " +
        "oversize=${oversize.findings.single().code} cross_format=${crossFormat.findings.single().code} " +
        "timeout=${timeout.code} defensive_ingress=true")
}

private fun dssePrimitiveKat() {
    val batch = EvidenceBatchClass.SYNTHETIC_RESULT
    val pair = Oracle.p256()
    val payload = "{}".toByteArray()
    val payloadTypeBytes = batch.payloadType.toByteArray()
    val pae = "DSSEv1 ${payloadTypeBytes.size} ${batch.payloadType} ${payload.size} ".toByteArray() + payload
    val signer = Signature.getInstance("SHA256withECDSA").also {
        it.initSign(pair.private)
        it.update(pae)
    }
    val signature = signer.sign()
    fun envelope(signatureBytes: ByteArray): ByteArray = CanonicalJson.bytes(Oracle.obj(mapOf(
        "payload" to Base64.getEncoder().encodeToString(payload),
        "payloadType" to batch.payloadType,
        "signatures" to listOf(mapOf(
            "keyid" to "${batch.keyId}.${Oracle.b64(Oracle.sha(pair.public.encoded))}",
            "sig" to Base64.getEncoder().encodeToString(signatureBytes),
        )),
    )))
    check(verifyDsse(batch, envelope(signature), pair.public.encoded).payload.contentEquals(payload))
    val forged = signature.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
    val red = try {
        verifyDsse(batch, envelope(forged), pair.public.encoded)
        error("forged DSSE accepted")
    } catch (refusal: Refusal) {
        refusal
    }
    check(red.code == FindingCode.SIGNATURE_FAILED)
    println("ATTACKED DSSE primitive red=${red.code} exact_payload_type_and_signature=true")
}

private fun exactNistCurveParametersKat() {
    val genuineP256 = Oracle.p256().public as java.security.interfaces.ECPublicKey
    check(isExactNistCurve(genuineP256, "secp256r1"))
    check(!isExactNistCurve(genuineP256, "secp384r1"))
    val genuineSpec = genuineP256.params
    val forgedSpec = java.security.spec.ECParameterSpec(
        genuineSpec.curve,
        genuineSpec.generator,
        genuineSpec.order.subtract(java.math.BigInteger.ONE),
        genuineSpec.cofactor,
    )
    val nonNistKey = object : java.security.interfaces.ECPublicKey {
        override fun getAlgorithm(): String = "EC"
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = genuineP256.encoded
        override fun getW(): java.security.spec.ECPoint = genuineP256.w
        override fun getParams(): java.security.spec.ECParameterSpec = forgedSpec
    }
    check(nonNistKey.params.curve.field.fieldSize == 256)
    check(!isExactNistCurve(nonNistKey, "secp256r1"))
    val jwsBytes = "${Oracle.b64(CanonicalJson.bytes(Oracle.obj(mapOf("alg" to "ES256"))))}" +
        ".${Oracle.b64(CanonicalJson.bytes(Oracle.obj(mapOf("k" to "v"))))}" +
        ".${Oracle.b64(ByteArray(64) { 1 })}"
    val jws = decodeJws(jwsBytes.toByteArray(Charsets.US_ASCII))
    val refusal = try {
        verifyEcJose(jws, nonNistKey, setOf("ES256"))
        error("non-NIST 256-bit curve was accepted")
    } catch (failure: Refusal) {
        failure
    }
    check(refusal.code == FindingCode.WRONG_KEY)
}

private fun ecOnCurveAndVerifyBoundsKat() {
    val p256PrimeBytes = Oracle.fixed32(
        java.math.BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16),
    )
    val p256OrderBytes = Oracle.fixed32(
        java.math.BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16),
    )
    val zero32 = ByteArray(32)
    val badJwks = listOf(
        mapOf("crv" to "P-256", "kty" to "EC", "x" to Oracle.b64(zero32), "y" to Oracle.b64(zero32)),
        mapOf("crv" to "P-256", "kty" to "EC", "x" to Oracle.b64(p256PrimeBytes), "y" to Oracle.b64(zero32)),
    )

    val fixture = walletFixture(1)
    val validation = ValidationService()
    for (badJwk in badJwks) {
        val badWia = Oracle.jws(
            mapOf("alg" to "ES256", "typ" to "oauth-client-attestation+jwt", "x5c" to Oracle.x5c(fixture.chain.leaf)),
            fixture.wiaPayload + ("cnf" to mapOf("jwk" to badJwk)),
            fixture.chain.leafPair,
        )
        expect(
            validation.validate(WiaKaRequest(
                context("wia-ka-v1"), badWia, fixture.ka, fixture.chain.root.encoded, CLIENT, NONCE,
                NOW.plusSeconds(86_400), fixture.teardown, fixture.statusRootNotAfter, 1, OneUseState.FRESH, fixture.signerTrust,
            )),
            ValidationOutcome.INVALID,
            FindingCode.WRONG_KEY,
        )

        val badKa = Oracle.jws(
            mapOf("alg" to "ES256", "typ" to "key-attestation+jwt", "x5c" to Oracle.x5c(fixture.kaLeaf)),
            fixture.kaPayload + ("attested_keys" to listOf(badJwk)),
            fixture.kaPair,
        )
        expect(
            validation.validate(WiaKaRequest(
                context("wia-ka-v1"), fixture.wia, badKa, fixture.chain.root.encoded, CLIENT, NONCE,
                NOW.plusSeconds(86_400), fixture.teardown, fixture.statusRootNotAfter, 1, OneUseState.FRESH, fixture.signerTrust,
            )),
            ValidationOutcome.INVALID,
            FindingCode.WRONG_KEY,
        )
    }

    for ((badX, badY) in listOf(zero32 to zero32, p256PrimeBytes to zero32)) {
        val badDeviceKey = com.upokecenter.cbor.CBORObject.NewMap()
            .Add(1, 2).Add(-1, 1).Add(-2, badX).Add(-3, badY)
        expect(
            validateMdoc(mdocFixture(32, deviceKeyOverride = badDeviceKey)),
            ValidationOutcome.INVALID,
            FindingCode.DEVICE_KEY_BINDING,
        )
    }

    val genuineP256 = Oracle.p256().public as java.security.interfaces.ECPublicKey
    val badAlgorithmKey = object : java.security.interfaces.ECPublicKey {
        override fun getAlgorithm(): String = "NOT_EC"
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = genuineP256.encoded
        override fun getW(): java.security.spec.ECPoint = genuineP256.w
        override fun getParams(): java.security.spec.ECParameterSpec = genuineP256.params
    }
    val jwsHeader = Oracle.b64(CanonicalJson.bytes(Oracle.obj(mapOf("alg" to "ES256"))))
    val jwsPayload = Oracle.b64(CanonicalJson.bytes(Oracle.obj(mapOf("k" to "v"))))
    val validRangeSig = ByteArray(64).also { it[31] = 1; it[63] = 1 }
    val initVerifyJws = decodeJws("$jwsHeader.$jwsPayload.${Oracle.b64(validRangeSig)}".toByteArray(Charsets.US_ASCII))
    val initVerifyRefusal = try {
        verifyEcJose(initVerifyJws, badAlgorithmKey, setOf("ES256"))
        error("invalid EC key algorithm escaped initVerify")
    } catch (failure: Refusal) {
        failure
    }
    check(initVerifyRefusal.code == FindingCode.SIGNATURE_FAILED)

    val outOfRangeRSig = p256OrderBytes + ByteArray(32).also { it[31] = 1 }
    val badRJws = decodeJws("$jwsHeader.$jwsPayload.${Oracle.b64(outOfRangeRSig)}".toByteArray(Charsets.US_ASCII))
    val badRRefusal = try {
        verifyEcJose(badRJws, genuineP256, setOf("ES256"))
        error("r == order was accepted")
    } catch (failure: Refusal) {
        failure
    }
    check(badRRefusal.code == FindingCode.HIGH_S_SIGNATURE)
}

internal fun context(
    artefactVersion: String = "test-v1",
    profile: String = "onboarding-synthetic-v1",
): ValidationContext = ValidationContext(
    artefactVersion, profile, "2026-08-29", "svc-val-active-policy", "1.0.0", NOW,
)

internal val NOW: Instant = Instant.parse("2026-08-29T12:00:00Z")
