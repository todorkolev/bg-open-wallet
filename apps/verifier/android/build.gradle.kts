import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.File
import java.io.InputStreamReader
import java.net.URI
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose)
}

// Production trust anchors are provisioned outside the repository (see ProvisionTrustAssets).
val trustAnchorsDir = providers.gradleProperty("bgowTrustAnchorsDir")
    .orElse(providers.environmentVariable("BGOW_TRUST_ANCHORS_DIR"))
    .map { layout.projectDirectory.file(it).asFile.absolutePath }
val allowMissingTrustAnchors = providers.gradleProperty("bgowAllowMissingTrustAnchors")
    .orElse(providers.environmentVariable("BGOW_ALLOW_MISSING_TRUST_ANCHORS"))
    .map { it.equals("true", ignoreCase = true) || it == "1" }
    .orElse(false)

val runSuffix = providers.gradleProperty("bgowRunSuffix")
val verifierApplicationId = runSuffix.map { suffix ->
    require(suffix.matches(Regex("[0-9a-f]{32}"))) {
        "bgowRunSuffix must be the 32 lowercase hexadecimal digits of the run-scoped identity."
    }
    "bg.openwallet.synthetic.r$suffix.verifier"
}.orElse("bg.openwallet.verifier")

android {
    namespace = "bg.openwallet.verifier"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = verifierApplicationId.get()
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    // AndroidX publishes this pre-stripped binary. Package it without requiring an NDK.
    packaging.jniLibs.keepDebugSymbols += "**/libandroidx.graphics.path.so"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Shared test-only mdoc issuer / LoTE fixtures (public wallet-core APIs only).
    sourceSets["test"].kotlin.directories.add("../../android-wallet/src/testFixtures/kotlin")
}

val VERIFIER_OPERATOR_ANCHORS = "lote-operator-anchors.base64"
val VERIFIER_STATUS_BUNDLE = "status-lists.jws"

androidComponents {
    onVariants { variant ->
        val provision = tasks.register<ProvisionTrustAssets>("provision${variant.name.replaceFirstChar(Char::uppercase)}TrustAssets") {
            sourcePath.set(trustAnchorsDir)
            packagePath.set("bg/openwallet/verifier/proximity")
            fileNames.set(listOf(VERIFIER_OPERATOR_ANCHORS, "iaca-trust-list.base64", "verifier-iaca-trust-list.jws", VERIFIER_STATUS_BUNDLE,
                "poa-verifier-trust.json", "poa-document-signer-crl.b64", "verifier-trusted-time.json",
                "rp-access-crl.b64", "rp-registry-projection.jws", "rp-projection-signers.base64", "rp-projection-genesis.sha256"))
            outputDirectory.set(layout.buildDirectory.dir("generated/bgowTrust/${variant.name}"))
        }
        variant.sources.resources?.addGeneratedSourceDirectory(provision, ProvisionTrustAssets::outputDirectory)
    }
}

// Distributable release builds must embed the operator anchors that verify the IACA trust list.
val verifyReleaseTrustAnchors = tasks.register<VerifyTrustAnchorsProvisioned>("verifyReleaseTrustAnchors") {
    group = "verification"
    description = "Fails release packaging when the LoTE operator anchors are not provisioned."
    sourcePath.set(trustAnchorsDir)
    requiredFiles.set(listOf(VERIFIER_OPERATOR_ANCHORS))
    allowMissing.set(allowMissingTrustAnchors)
}
tasks.matching { it.name == "assembleRelease" || it.name == "bundleRelease" }.configureEach {
    dependsOn(verifyReleaseTrustAnchors)
}

dependencies {
    implementation(project(":proximity-core"))
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    testImplementation("junit:junit:4.13.2")

    // Use the Lifecycle and Saved State artifacts admitted to the sealed Maven repository.
    constraints {
        implementation("androidx.lifecycle:lifecycle-common-java8:2.10.0")
        implementation("androidx.lifecycle:lifecycle-process:2.10.0")
        implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.10.0")
        implementation("androidx.savedstate:savedstate-ktx:1.4.0")
    }
}

val verifyStatusBundleProvisioning = tasks.register<VerifyStatusBundleProvisioning>("verifyStatusBundleProvisioning") {
    group = "verification"
    description = "Checks trust asset validation for multi-snapshot offline status bundles."
    duplicateMemberBundle.set(layout.projectDirectory.file("proximity-core/src/test/resources/duplicate-status-list-member.jws"))
    bomPayloadBundle.set(layout.projectDirectory.file("proximity-core/src/test/resources/bom-status-list-payload.jws"))
}
tasks.matching { it.name == "testDebugUnitTest" }.configureEach { dependsOn(verifyStatusBundleProvisioning) }

tasks.withType<Test>().configureEach {
    inputs.dir(layout.projectDirectory.dir("src/main"))
    inputs.dir(layout.projectDirectory.dir("proximity-core/src/main"))
    systemProperty("verifier.mainSources", layout.projectDirectory.dir("src/main").asFile.absolutePath)
}

/**
 * Copies the production trust anchors (operator anchors, signed trust list) from
 * `-PbgowTrustAnchorsDir` / `BGOW_TRUST_ANCHORS_DIR` into a generated Java-resources directory
 * under the package path the runtime reads them from. Every file is validated before packaging:
 * `.base64` files contain DER X.509 certificates. The status bundle contains one compact JWS per line;
 * other `.jws` files contain a single compact JWS.
 */
abstract class ProvisionTrustAssets : DefaultTask() {
    @get:Input @get:Optional abstract val sourcePath: Property<String>
    @get:Input abstract val packagePath: Property<String>
    @get:Input abstract val fileNames: ListProperty<String>
    @get:OutputDirectory abstract val outputDirectory: DirectoryProperty

    init {
        doNotTrackState("Reads the externally provisioned trust anchor directory.")
    }

    @TaskAction
    fun provision() {
        val root = outputDirectory.get().asFile
        root.deleteRecursively()
        val target = File(root, packagePath.get()).apply { mkdirs() }
        val source = sourcePath.orNull?.takeIf(String::isNotBlank)?.let(::File) ?: return
        require(source.isDirectory) { "Trust anchor directory does not exist: $source" }
        for (name in fileNames.get()) {
            val file = File(source, name)
            if (!file.isFile) continue
            validate(name, file)
            file.copyTo(File(target, name), overwrite = true)
        }
    }

    companion object {
        private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
        private fun ByteArray.hasUtf8Bom() =
            size >= 3 && this[0] == 0xEF.toByte() && this[1] == 0xBB.toByte() && this[2] == 0xBF.toByte()

        private fun ByteArray.hasUnicodeEscape(): Boolean {
            var inString = false
            var index = 0
            while (index < size) {
                when (this[index++].toInt()) {
                    0x22 -> inString = !inString
                    0x5C -> if (inString && index < size) {
                        if (this[index++].toInt() == 0x75) return true
                    }
                }
            }
            return false
        }

        private fun statusString(bytes: ByteArray, part: String, member: String): String {
            require(!bytes.hasUtf8Bom()) { "Status snapshot $part must not start with a UTF-8 BOM" }
            require(!bytes.hasUnicodeEscape()) { "Status snapshot $part must not contain Unicode escapes" }
            return JsonReader(InputStreamReader(bytes.inputStream(), Charsets.UTF_8.newDecoder())).use { json ->
                json.strictness = Strictness.STRICT
                json.beginObject()
                val fields = mutableSetOf<String>()
                var value: String? = null
                while (json.hasNext()) {
                    val field = json.nextName()
                    require(fields.add(field)) { "Duplicate status snapshot $part field" }
                    if (field == member) {
                        require(json.peek() == JsonToken.STRING) { "Status snapshot $member must be a string" }
                        value = json.nextString()
                    } else {
                        validateStatusValue(json, part, depth = 1)
                    }
                }
                json.endObject()
                require(json.peek() == JsonToken.END_DOCUMENT) { "Unexpected data after status snapshot $part" }
                requireNotNull(value) { "Status snapshot $part has no $member" }
            }
        }

        private fun validateStatusValue(json: JsonReader, part: String, depth: Int) {
            require(depth <= 32) { "Status snapshot JSON nesting limit exceeded" }
            when (json.peek()) {
                JsonToken.BEGIN_OBJECT -> {
                    json.beginObject()
                    val fields = mutableSetOf<String>()
                    while (json.hasNext()) {
                        require(fields.add(json.nextName())) { "Duplicate status snapshot $part field" }
                        validateStatusValue(json, part, depth + 1)
                    }
                    json.endObject()
                }
                JsonToken.BEGIN_ARRAY -> {
                    json.beginArray()
                    while (json.hasNext()) validateStatusValue(json, part, depth + 1)
                    json.endArray()
                }
                JsonToken.NUMBER -> require(json.nextString().toLongOrNull() != null) { "Expected a status snapshot integer" }
                JsonToken.STRING -> json.nextString()
                JsonToken.BOOLEAN -> json.nextBoolean()
                JsonToken.NULL -> json.nextNull()
                else -> error("Expected a status snapshot JSON value")
            }
        }

        fun validate(name: String, file: File) {
            val maxBytes = if (name == "status-lists.jws") 4L * 1024 * 1024 else 2_000_000L
            require(file.length() <= maxBytes) { "$name exceeds the trust asset size limit" }
            val bytes = file.readBytes()
            require(name != "status-lists.jws" || !bytes.hasUtf8Bom()) { "$name must not start with a UTF-8 BOM" }
            val text = bytes.toString(Charsets.US_ASCII)
            if (name == "rp-projection-signers.base64") {
                val keyFactory = KeyFactory.getInstance("EC")
                val keys = text.lineSequence().map { line -> line.filterNot(Char::isWhitespace) }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .map { keyFactory.generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(it))) }
                    .toList()
                require(keys.isNotEmpty()) { "$name contains no EC SPKI public keys" }
            } else if (name.endsWith(".base64")) {
                val factory = CertificateFactory.getInstance("X.509")
                val certificates = text.lineSequence().map { line -> line.filterNot(Char::isWhitespace) }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .map { factory.generateCertificate(Base64.getDecoder().decode(it).inputStream()) }
                    .toList()
                require(certificates.isNotEmpty()) { "$name contains no certificates" }
            } else if (name.endsWith(".b64")) {
                val crlDer = Base64.getDecoder().decode(text.filterNot(Char::isWhitespace))
                require(crlDer.isNotEmpty()) { "$name is empty" }
                CertificateFactory.getInstance("X.509").generateCRL(crlDer.inputStream())
            } else if (name == "status-lists.jws") {
                val snapshots = text.trim().lineSequence().map(String::trim).toList()
                require(snapshots.size in 1..32) { "$name must contain at most 32 snapshots" }
                val subjects = mutableSetOf<String>()
                val decoder = Base64.getUrlDecoder()
                for (line in snapshots) {
                    require(line.length <= 1_048_576 && compactJws.matches(line)) {
                        "$name must contain one compact JWS per line"
                    }
                    val parts = line.split('.').map(decoder::decode)
                    statusString(parts[0], "header", "alg")
                    val subject = statusString(parts[1], "payload", "sub")
                    val uri = URI.create(subject)
                    require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null && uri.fragment == null) {
                        "$name snapshot subject must be an HTTPS URI"
                    }
                    require(subjects.add(subject)) { "$name contains a duplicate snapshot URI" }
                }
            } else if (name.endsWith(".sha256")) {
                require(Regex("^[0-9a-f]{64}$").matches(text.trim())) { "$name must be a 64-character lowercase hex SHA-256 digest" }
            } else if (name.endsWith(".jws")) {
                require(compactJws.matches(text.trim())) { "$name is not a compact JWS" }
            }
        }
    }
}

abstract class VerifyStatusBundleProvisioning : DefaultTask() {
    @get:InputFile abstract val duplicateMemberBundle: RegularFileProperty
    @get:InputFile abstract val bomPayloadBundle: RegularFileProperty

    @TaskAction
    fun verify() {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        fun encoded(value: String) = encoder.encodeToString(value.toByteArray(Charsets.UTF_8))
        fun snapshot(subject: String) = "${encoded("""{"alg":"ES256","typ":"statuslist+jwt"}""")}." +
            "${encoded("""{"exp":1800000000,"iat":1799999000,"status_list":{"bits":1,"lst":"eJxjAAAAAQAB"},"sub":"$subject"}""")}.c2ln"
        val first = snapshot("https://status.example.test/pid")
        val second = snapshot("https://status.example.test/mdl")
        val snapshots = "$first\n$second\n"
        val statusBundle = File(temporaryDir, "status-lists.jws")
        statusBundle.writeText(snapshots)
        ProvisionTrustAssets.validate(statusBundle.name, statusBundle)
        check(runCatching {
            ProvisionTrustAssets.validate(statusBundle.name, duplicateMemberBundle.get().asFile)
        }.exceptionOrNull()?.message == "Duplicate status snapshot payload field")
        check(runCatching {
            ProvisionTrustAssets.validate(statusBundle.name, bomPayloadBundle.get().asFile)
        }.exceptionOrNull()?.message == "Status snapshot payload must not start with a UTF-8 BOM")
        val malformedHeaders = mapOf(
            """{"alg":"ES256","alg":"ES256"}""" to "Duplicate status snapshot header field",
            """${0xFEFF.toChar()}{"alg":"ES256"}""" to "Status snapshot header must not start with a UTF-8 BOM",
            """{"alg":"${0x5C.toChar()}${'u'}0045S256"}""" to "Status snapshot header must not contain Unicode escapes",
        )
        for ((header, message) in malformedHeaders) {
            statusBundle.writeText("${encoded(header)}.${first.substringAfter('.')}")
            check(runCatching { ProvisionTrustAssets.validate(statusBundle.name, statusBundle) }
                .exceptionOrNull()?.message == message)
        }
        val backslash = 0x5C.toChar()
        val escapedSubject = snapshot("https://status.example.test/${backslash}${'u'}0070id")
        statusBundle.writeText(escapedSubject)
        check(runCatching { ProvisionTrustAssets.validate(statusBundle.name, statusBundle) }
            .exceptionOrNull()?.message == "Status snapshot payload must not contain Unicode escapes")
        val escapedBackslash = """{"alg":"ES256","extension":"${backslash}${backslash}${'u'}0045"}"""
        statusBundle.writeText("${encoded(escapedBackslash)}.${first.substringAfter('.')}")
        ProvisionTrustAssets.validate(statusBundle.name, statusBundle)
        statusBundle.writeText("${0xFEFF.toChar()}$snapshots")
        check(runCatching { ProvisionTrustAssets.validate(statusBundle.name, statusBundle) }
            .exceptionOrNull()?.message == "status-lists.jws must not start with a UTF-8 BOM")
        val invalid = mapOf(
            "empty bundle" to " ",
            "trailing non-JWS" to snapshots + "bad",
            "comment" to snapshots + "# comment",
            "empty payload" to "e30..c2ln",
            "interior blank line" to "$first\n \n$second\n",
            "duplicate subject" to "$first\n$first\n",
            "non-JSON payload" to "${first.substringBefore('.')}.YQ.c2ln",
            "missing subject" to "${first.substringBefore('.')}.${encoded("""{"status_list":{"bits":1}}""")}.c2ln",
            "duplicate subject member" to "${first.substringBefore('.')}.${encoded("""{"sub":"https://status.example.test/pid","sub":"https://status.example.test/mdl"}""")}.c2ln",
            "malformed nested JSON" to "${first.substringBefore('.')}.${encoded("""{"sub":"https://status.example.test/pid","status_list":{"bits":1,}}""")}.c2ln",
            "insecure subject" to snapshot("http://status.example.test/pid"),
            "undecodable header" to "a.${first.substringAfter('.')}",
            "undecodable signature" to "${first.substringBeforeLast('.')}.a",
        )
        for ((reason, bundle) in invalid) {
            statusBundle.writeText(bundle)
            check(runCatching { ProvisionTrustAssets.validate(statusBundle.name, statusBundle) }.isFailure) {
                "Status bundle provisioning accepted $reason"
            }
        }
        statusBundle.writeText(snapshots)
        check(runCatching { ProvisionTrustAssets.validate("verifier-iaca-trust-list.jws", statusBundle) }.isFailure)
        statusBundle.writeText(snapshots.padEnd(4_194_304, ' '))
        ProvisionTrustAssets.validate(statusBundle.name, statusBundle)
        statusBundle.appendText(" ")
        check(runCatching { ProvisionTrustAssets.validate(statusBundle.name, statusBundle) }
            .exceptionOrNull()?.message == "status-lists.jws exceeds the trust asset size limit")

        // Finding #2: validate all 3 ReaderAuth packaged resources (rp-registry-projection.jws, rp-projection-signers.base64, rp-access-crl.b64).
        val rpProjection = File(temporaryDir, "rp-registry-projection.jws")
        rpProjection.writeText(first)
        ProvisionTrustAssets.validate(rpProjection.name, rpProjection)

        val keyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val rpSigners = File(temporaryDir, "rp-projection-signers.base64")
        rpSigners.writeText(Base64.getEncoder().encodeToString(keyPair.public.encoded) + "\n")
        ProvisionTrustAssets.validate(rpSigners.name, rpSigners)
        val emptySigners = File(temporaryDir, "rp-projection-signers.base64")
        emptySigners.writeText("# empty\n")
        check(runCatching { ProvisionTrustAssets.validate(emptySigners.name, emptySigners) }.isFailure)

        val badCrl = File(temporaryDir, "rp-access-crl.b64")
        badCrl.writeText(Base64.getEncoder().encodeToString(byteArrayOf(0x30, 0x00)))
        check(runCatching { ProvisionTrustAssets.validate(badCrl.name, badCrl) }.isFailure)
    }
}

/** Fails a production release build unless the operator anchors are provisioned (or explicitly waived). */
abstract class VerifyTrustAnchorsProvisioned : DefaultTask() {
    @get:Input @get:Optional abstract val sourcePath: Property<String>
    @get:Input abstract val requiredFiles: ListProperty<String>
    @get:Input abstract val allowMissing: Property<Boolean>

    init {
        doNotTrackState("Reads the externally provisioned trust anchor directory.")
    }

    @TaskAction
    fun verify() {
        val source = sourcePath.orNull?.takeIf(String::isNotBlank)?.let(::File)
        val missing = requiredFiles.get().filter { name ->
            val file = source?.let { File(it, name) }
            file == null || !file.isFile || runCatching { ProvisionTrustAssets.validate(name, file) }.isFailure
        }
        if (missing.isEmpty()) return
        if (allowMissing.get()) {
            logger.warn("WARNING: production trust anchors missing (${missing.joinToString()}); waived by bgowAllowMissingTrustAnchors. This build is NOT releasable.")
            return
        }
        throw GradleException(
            "Production release requires provisioned trust anchors (${missing.joinToString()}). " +
                "Set -PbgowTrustAnchorsDir=<dir> (or BGOW_TRUST_ANCHORS_DIR), or pass " +
                "-PbgowAllowMissingTrustAnchors=true for offline CI builds that are never distributed.",
        )
    }
}
