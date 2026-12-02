import java.io.File
import java.security.cert.CertificateFactory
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
            fileNames.set(listOf(VERIFIER_OPERATOR_ANCHORS, "iaca-trust-list.base64", "verifier-iaca-trust-list.jws", VERIFIER_STATUS_BUNDLE))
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
            val text = file.readText(Charsets.US_ASCII)
            require(text.length <= 2_000_000) { "$name exceeds the trust asset size limit" }
            validate(name, text)
            file.copyTo(File(target, name), overwrite = true)
        }
    }

    companion object {
        private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")

        fun validate(name: String, text: String) {
            if (name.endsWith(".base64")) {
                val factory = CertificateFactory.getInstance("X.509")
                val certificates = text.lineSequence().map { line -> line.filterNot(Char::isWhitespace) }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .map { factory.generateCertificate(Base64.getDecoder().decode(it).inputStream()) }
                    .toList()
                require(certificates.isNotEmpty()) { "$name contains no certificates" }
            } else if (name == "status-lists.jws") {
                val snapshots = text.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
                require(snapshots.isNotEmpty() && snapshots.all(compactJws::matches)) {
                    "$name must contain one compact JWS per non-blank line"
                }
            } else if (name.endsWith(".jws")) {
                require(compactJws.matches(text.trim())) { "$name is not a compact JWS" }
            }
        }
    }
}

abstract class VerifyStatusBundleProvisioning : DefaultTask() {
    @TaskAction
    fun verify() {
        val snapshots = "e30.YQ.c2ln\n\n e30.Yg.c2ln\n"
        ProvisionTrustAssets.validate("status-lists.jws", snapshots)
        for (invalid in listOf(" ", snapshots + "bad", snapshots + "# comment", "e30..c2ln")) {
            check(runCatching { ProvisionTrustAssets.validate("status-lists.jws", invalid) }.isFailure)
        }
        check(runCatching { ProvisionTrustAssets.validate("verifier-iaca-trust-list.jws", snapshots) }.isFailure)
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
            file == null || !file.isFile || runCatching { ProvisionTrustAssets.validate(name, file.readText(Charsets.US_ASCII)) }.isFailure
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
