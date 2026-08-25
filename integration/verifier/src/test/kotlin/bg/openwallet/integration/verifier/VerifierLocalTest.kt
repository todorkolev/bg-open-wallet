package bg.openwallet.integration.verifier

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

private val EXPECTED_PLATFORMS = listOf(ReaderPlatform.ANDROID_KEYSTORE, ReaderPlatform.IOS_VALIDATED_RESULT)
private val EXPECTED_ALGORITHMS = listOf(ReaderAlgorithm.ES256)
private val EXPECTED_KEY_PURPOSES = listOf(ReaderKeyPurpose.READER_AUTH_ONLY)

private val TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "android-mandatory-readerauth" to ::androidMandatoryReaderAuth,
    "android-capability-refusals" to ::androidCapabilityRefusals,
    "android-signer-failure" to ::androidSignerFailure,
    "ios-validated-only" to ::iosValidatedOnly,
    "readerauth-oracle-completeness" to ::readerAuthOracleCompleteness,
    "obligation-map-completeness" to ::obligationMapCompleteness,
)

fun main(args: Array<String>) {
    val selected = when {
        args.isEmpty() -> TESTS
        args.size == 2 && args[0] == "--test" -> linkedMapOf(
            args[1] to requireNotNull(TESTS[args[1]]) { "unknown test ${args[1]}" },
        )
        else -> error("usage: VerifierLocalTestKt [--test NAME]")
    }
    selected.forEach { (name, test) ->
        test()
        println("PASS $name")
    }
    println("PROOF verifier-local tests=${selected.size} readerauth=mandatory")
}

private val binding = ReaderInstanceBinding(
    rpId = "rp-syn-age-check",
    serviceInstanceId = "rp-syn-age-check-v1",
    certificateReference = "synthetic-reader-leaf-v1",
)

private class SigningCapability(
    override val descriptor: ReaderSignerDescriptor = validDescriptor(),
    private val failSigning: Boolean = false,
    curve: String = "secp256r1",
) : NonExportableReaderAuthSigner {
    private val keyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec(curve))
        generateKeyPair()
    }
    var calls = 0
    override val publicKey = keyPair.public

    override fun signDetached(readerAuthenticationBytes: ByteArray): ByteArray {
        calls += 1
        if (failSigning) error("KEYSTORE_SIGNING_FAILED")
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private)
            update(readerAuthenticationBytes)
            sign()
        }
    }
}

private fun validDescriptor() = ReaderSignerDescriptor(
    platform = ReaderPlatform.ANDROID_KEYSTORE,
    algorithm = ReaderAlgorithm.ES256,
    keyPurpose = ReaderKeyPurpose.READER_AUTH_ONLY,
    nonExportable = true,
    hardwareBound = true,
    binding = binding,
)

private fun androidMandatoryReaderAuth() {
    val capability = SigningCapability()
    val fork = AndroidVerifierFork(AndroidReaderAuthSignerProvider { requested ->
        check(requested == binding)
        capability
    })
    val input = "ISO_READER_AUTHENTICATION_BYTES".toByteArray()
    val result = fork.createReaderAuthentication(binding, input)
    check(result.algorithm == ReaderAlgorithm.ES256)
    check(result.certificateReference == binding.certificateReference)
    check(result.detachedSignature.isNotEmpty())
    check(capability.calls == 1)
    check(Signature.getInstance("SHA256withECDSA").run {
        initVerify(capability.publicKey)
        update(input)
        verify(result.detachedSignature)
    })
}

private fun androidCapabilityRefusals() {
    val valid = validDescriptor()
    val invalid = listOf(
        valid.copy(platform = ReaderPlatform.IOS_VALIDATED_RESULT),
        valid.copy(nonExportable = false),
        valid.copy(hardwareBound = false),
        valid.copy(binding = binding.copy(rpId = "other-rp")),
        valid.copy(binding = binding.copy(serviceInstanceId = "other-instance")),
        valid.copy(binding = binding.copy(certificateReference = "other-certificate")),
    )
    invalid.forEach { descriptor ->
        val capability = SigningCapability(descriptor)
        assertFails("ANDROID_READER_AUTH_CAPABILITY_REJECTED") {
            AndroidVerifierFork(AndroidReaderAuthSignerProvider { capability })
                .createReaderAuthentication(binding, "valid-reader-auth-input".toByteArray())
        }
        check(capability.calls == 0) { "invalid capability reached signing" }
    }
    var providerCalls = 0
    assertFails("READER_AUTH_SIGNER_UNAVAILABLE") {
        AndroidVerifierFork(AndroidReaderAuthSignerProvider {
            providerCalls += 1
            error("READER_AUTH_SIGNER_UNAVAILABLE")
        }).createReaderAuthentication(binding, "valid-reader-auth-input".toByteArray())
    }
    check(providerCalls == 1)
    val wrongCurve = SigningCapability(curve = "secp384r1")
    assertFails("ANDROID_READER_AUTH_PUBLIC_KEY_REJECTED") {
        AndroidVerifierFork(AndroidReaderAuthSignerProvider { wrongCurve })
            .createReaderAuthentication(binding, "valid-reader-auth-input".toByteArray())
    }
    check(wrongCurve.calls == 0) { "P-384 key reached signing" }
}

private fun androidSignerFailure() {
    val capability = SigningCapability(failSigning = true)
    val fork = AndroidVerifierFork(AndroidReaderAuthSignerProvider { capability })
    assertFails("KEYSTORE_SIGNING_FAILED") {
        fork.createReaderAuthentication(binding, "valid-reader-auth-input".toByteArray())
    }
    check(capability.calls == 1)
    assertFails("READER_AUTH_INPUT_MISSING") { fork.createReaderAuthentication(binding, byteArrayOf()) }
    check(capability.calls == 1) { "missing input reached the signer" }
}

private fun iosValidatedOnly() {
    val valid = IosReaderAuthResult(
        isValidated = true,
        signatureValidated = true,
        certificateChainValidated = true,
        transcriptBound = true,
        rpBound = true,
        certificateReference = binding.certificateReference,
    )
    check(IosReaderAuthAdapter.accept(valid) == ValidatedReaderAuth(binding.certificateReference))
    listOf(
        valid.copy(isValidated = false),
        valid.copy(signatureValidated = false),
        valid.copy(certificateChainValidated = false),
        valid.copy(transcriptBound = false),
        valid.copy(rpBound = false),
        valid.copy(certificateReference = ""),
    ).forEach { candidate -> assertFails { IosReaderAuthAdapter.accept(candidate) } }
}

private fun readerAuthOracleCompleteness() {
    check(ReaderPlatform.entries == EXPECTED_PLATFORMS)
    check(ReaderAlgorithm.entries == EXPECTED_ALGORITHMS)
    check(ReaderKeyPurpose.entries == EXPECTED_KEY_PURPOSES)
    val signerMethods = NonExportableReaderAuthSigner::class.java.methods.map { it.name }.toSet()
    check(signerMethods == setOf("getDescriptor", "getPublicKey", "signDetached")) { "signer surface drifted: $signerMethods" }
    check(signerMethods.none { "export" in it.lowercase() || "private" in it.lowercase() })
    val forkMethods = AndroidVerifierFork::class.java.declaredMethods.map { it.name }.toSet()
    check(forkMethods == setOf("createReaderAuthentication"))
    val resultFields = ReaderAuthentication::class.java.declaredFields.map { it.name }.toSet()
    check(resultFields == setOf("algorithm", "certificateReference", "detachedSignature"))
}

private fun obligationMapCompleteness() {
    val expectedObligations = setOf(
        "AC2_ANDROID_NON_NULL_NON_EXPORTABLE_ES256",
        "AC2_ANDROID_REJECT_WRONG_CAPABILITY_BEFORE_REQUEST",
        "AC2_ANDROID_ES256_P256_ONLY",
        "AC2_ANDROID_SIGNER_FAILURE_NO_UNSIGNED_FALLBACK",
        "AC2_IOS_VALIDATED_ONLY",
        "FAULT_READERAUTH_ORACLE_COMPLETENESS",
        "FAULT_OBLIGATION_MAP_COMPLETENESS",
    )
    val lines = java.io.File("verification-obligations.tsv").readLines()
    check(lines.first() == "obligation\ttest")
    val rows = lines.drop(1).filter(String::isNotBlank).associate { line ->
        val fields = line.split('\t')
        check(fields.size == 2)
        fields[0] to fields[1]
    }
    check(rows.keys == expectedObligations)
    check(rows.values.all { it in TESTS })
    check(rows.values.all { it != "obligation-map-completeness" } || rows["FAULT_OBLIGATION_MAP_COMPLETENESS"] == "obligation-map-completeness")
}

private fun assertFails(message: String? = null, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull() ?: error("expected failure${message?.let { ": $it" } ?: ""}")
    if (message != null) check(message in (failure.message ?: "")) { "expected $message, got ${failure.message}" }
}
