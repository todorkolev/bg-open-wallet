import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.variant.BuiltArtifactsLoader
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.cert.CertificateFactory
import java.util.Base64
import java.util.zip.ZipFile
import javax.inject.Inject
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose)
}

// The offline toolchain omits the optional Compose group mapping producer.
composeCompiler {
    includeComposeMappingFile = false
}

val walletBuildTools = "37.0.0"
val WALLET_OPERATOR_ANCHORS = "wallet-lote-operator-anchors.base64"

// Production trust anchors are provisioned outside the repository (see ProvisionTrustAssets).
val trustAnchorsDir = providers.gradleProperty("bgowTrustAnchorsDir")
    .orElse(providers.environmentVariable("BGOW_TRUST_ANCHORS_DIR"))
    .map { layout.projectDirectory.file(it).asFile.absolutePath }
val syntheticTrustAnchorsDir = providers.gradleProperty("bgowSyntheticTrustAnchorsDir")
    .orElse(providers.environmentVariable("BGOW_SYNTHETIC_TRUST_ANCHORS_DIR"))
    .map { layout.projectDirectory.file(it).asFile.absolutePath }
    .orElse(trustAnchorsDir)
val allowMissingTrustAnchors = providers.gradleProperty("bgowAllowMissingTrustAnchors")
    .orElse(providers.environmentVariable("BGOW_ALLOW_MISSING_TRUST_ANCHORS"))
    .map { it.equals("true", ignoreCase = true) || it == "1" }
    .orElse(false)

val runSuffix = providers.gradleProperty("bgowRunSuffix")
val walletApplicationId = runSuffix.map { suffix ->
    require(suffix.matches(Regex("[0-9a-f]{32}"))) {
        "bgowRunSuffix must be the 32 lowercase hexadecimal digits of the run-scoped identity."
    }
    "bg.openwallet.synthetic.r$suffix.wallet"
}.orElse("bg.openwallet.synthetic.wallet")

val liveFullSelfCare = providers.gradleProperty("bgowLiveFullSelfCare").map { value ->
    value.toBooleanStrict()
}.orElse(providers.environmentVariable("BGOW_EXECUTION_OVERLAY").map { it == "SYNTHETIC_FULL_V1" }).orElse(false)

val selfCareTlsSpkiSha256 = providers.gradleProperty("bgowSelfCareTlsSpkiSha256").map { value ->
    require(value.matches(Regex("[A-Za-z0-9+/]{43}="))) {
        "bgowSelfCareTlsSpkiSha256 must be a base64-encoded SHA-256 SPKI digest."
    }
    value
}.orElse("")

fun productionDomain(property: String, environment: String, default: String) =
    providers.gradleProperty(property).orElse(providers.environmentVariable(environment)).orElse(default).map { domain ->
        require(domain.matches(Regex("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")) &&
            domain.length <= 253 && domain.split('.').all { it.length <= 63 } &&
            domain.substringAfterLast('.').any { it in 'a'..'z' } &&
            domain.substringAfterLast('.') !in setOf("test", "example", "invalid", "localhost", "local") &&
            domain !in setOf("example.com", "example.net", "example.org") &&
            setOf("example.com", "example.net", "example.org").none { domain.endsWith(".$it") }
        ) { "$property must be a public DNS domain." }
        domain
    }

val productionServiceDomain = productionDomain("bgowServiceDomain", "BGOW_SERVICE_DOMAIN", "bg-open-wallet.bg")
val productionWalletDomain = productionDomain("bgowWalletDomain", "BGOW_WALLET_DOMAIN", "wallet.${productionServiceDomain.get()}")
val productionSelfCareDomain = productionDomain("bgowSelfCareDomain", "BGOW_SELFCARE_DOMAIN", "selfcare.${productionServiceDomain.get()}")
val productionRunId = providers.gradleProperty("bgowLiveRunId").orElse(providers.environmentVariable("BGOW_LIVE_RUN_ID")).orElse("")
val productionReleaseSpki = providers.gradleProperty("bgowLiveReleaseKeySpki")
    .orElse(providers.environmentVariable("BGOW_LIVE_RELEASE_KEY_SPKI")).orElse("")

fun issuerMaterial(property: String, environment: String) =
    providers.gradleProperty(property).orElse(providers.environmentVariable(environment)).orElse("").map { value ->
        require(value.matches(Regex("[A-Za-z0-9+/=,]*"))) { "$property must contain base64 DER." }
        value
    }

val pidActivationReceiptSpki = issuerMaterial("bgowPidActivationReceiptSpki", "BGOW_PID_ACTIVATION_RECEIPT_SPKI")
val pidSigningHistory = issuerMaterial("bgowPidSigningHistory", "BGOW_PID_SIGNING_HISTORY_BASE64")
val poaIssuerRoots = issuerMaterial("bgowPoaIssuerRoots", "BGOW_POA_ISSUER_ROOTS_DER_BASE64")
val poaStatusSpki = issuerMaterial("bgowPoaStatusSignerSpki", "BGOW_POA_STATUS_SIGNER_SPKI")
val poaDocumentCrl = issuerMaterial("bgowPoaDocumentCrl", "BGOW_POA_DOCUMENT_CRL_BASE64")
val pidSdJwtIssuerRoots = issuerMaterial("bgowPidSdJwtIssuerRoots", "BGOW_PID_SD_JWT_ISSUER_ROOTS_DER_BASE64")
val trustedTimePins = issuerMaterial("bgowTrustedTimePins", "BGOW_TRUSTED_TIME_PINS_BASE64")
val rpProjectionGenesisSha256 = providers.gradleProperty("bgowRpProjectionGenesisSha256")
    .orElse(providers.environmentVariable("BGOW_RP_PROJECTION_GENESIS_SHA256")).orElse("").map { value ->
        require(value.isEmpty() || value.matches(Regex("[0-9a-f]{64}"))) {
            "bgowRpProjectionGenesisSha256 must be a 64-char lowercase hex SHA-256 digest."
        }
        value
    }
val runPlannedTeardown = providers.gradleProperty("bgowRunPlannedTeardown")
    .orElse(providers.environmentVariable("BGOW_RUN_PLANNED_TEARDOWN")).orElse("").map { value ->
        require(value.isEmpty() || value.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"))) {
            "bgowRunPlannedTeardown must be an RFC 3339 UTC timestamp."
        }
        value
    }

val liveMembershipAuthorizationServer = providers.gradleProperty("bgowFullMembershipAuthorizationServer")
    .orElse(providers.environmentVariable("BGOW_FULL_MEMBERSHIP_AUTHORIZATION_SERVER")).orElse("").map { value ->
        require(value.isEmpty() || value.matches(Regex("https://[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9_-]+)*"))) {
            "The FULL membership authorization server must be an HTTPS issuer URI."
        }
        value
    }

fun replacementReference(property: String, environment: String) =
    providers.gradleProperty(property).orElse(providers.environmentVariable(environment)).orElse("").map { value ->
        require(value.isEmpty() || value.matches(Regex("[A-Za-z0-9_-]{22}")))
        value
    }

val replacementPredecessor = replacementReference("bgowPidReplacementPredecessor", "BGOW_PID_REPLACEMENT_PREDECESSOR")
val replacementStatusCommit = replacementReference("bgowPidReplacementStatusCommit", "BGOW_PID_REPLACEMENT_STATUS_COMMIT")

android {
    namespace = "bg.openwallet.wallet"
    compileSdk = 37
    buildToolsVersion = walletBuildTools

    defaultConfig {
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
        buildConfigField("String", "LIVE_MEMBERSHIP_AUTHORIZATION_SERVER", "\"${liveMembershipAuthorizationServer.get()}\"")
        require(replacementPredecessor.get().isEmpty() == replacementStatusCommit.get().isEmpty())
        buildConfigField("String", "PID_REPLACEMENT_PREDECESSOR", "\"${replacementPredecessor.get()}\"")
        buildConfigField("String", "PID_REPLACEMENT_STATUS_COMMIT", "\"${replacementStatusCommit.get()}\"")
        buildConfigField("String", "PID_ACTIVATION_RECEIPT_SPKI", "\"${pidActivationReceiptSpki.get()}\"")
        buildConfigField("String", "POA_ISSUER_ROOTS", "\"${poaIssuerRoots.get()}\"")
        buildConfigField("String", "POA_STATUS_SIGNER_SPKI", "\"${poaStatusSpki.get()}\"")
        buildConfigField("String", "POA_DOCUMENT_CRL", "\"${poaDocumentCrl.get()}\"")
        buildConfigField("String", "PID_SIGNING_HISTORY", "\"${pidSigningHistory.get()}\"")
        buildConfigField("String", "PID_SD_JWT_ISSUER_ROOTS", "\"${pidSdJwtIssuerRoots.get()}\"")
        buildConfigField("String", "RUN_PLANNED_TEARDOWN", "\"${runPlannedTeardown.get()}\"")
        buildConfigField("String", "TRUSTED_TIME_PINS", "\"${trustedTimePins.get()}\"")
        buildConfigField("String", "RP_PROJECTION_GENESIS_SHA256", "\"${rpProjectionGenesisSha256.get()}\"")
    }

    flavorDimensions += "environment"
    productFlavors {
        create("synthetic") {
            dimension = "environment"
            applicationId = walletApplicationId.get()
            versionNameSuffix = "-synthetic"
            manifestPlaceholders["bgowWalletDomain"] = "wallet.bg-open-wallet.test"
            buildConfigField("String", "WALLET_DOMAIN", "\"wallet.bg-open-wallet.test\"")
        }
        create("production") {
            dimension = "environment"
            applicationId = "bg.openwallet.wallet"
            val walletDomain = productionWalletDomain.get()
            val selfCareDomain = productionSelfCareDomain.get()
            val runId = productionRunId.get()
            val releaseSpki = productionReleaseSpki.get()
            require(runId.isEmpty() == releaseSpki.isEmpty() && runId.matches(Regex("[A-Za-z0-9_-]{0,96}")) &&
                releaseSpki.matches(Regex("[A-Za-z0-9+/_-]{0,510}={0,2}"))
            ) { "Provision a valid production run ID and release SPKI together." }
            manifestPlaceholders["bgowWalletDomain"] = walletDomain
            buildConfigField("String", "WALLET_DOMAIN", "\"$walletDomain\"")
            buildConfigField("String", "SERVICE_DOMAIN", "\"${productionServiceDomain.get()}\"")
            buildConfigField("String", "SELF_CARE_DOMAIN", "\"$selfCareDomain\"")
            buildConfigField("String", "LIVE_RUN_ID", "\"$runId\"")
            buildConfigField("String", "LIVE_RELEASE_SPKI", "\"$releaseSpki\"")
            buildConfigField("boolean", "LIVE_FULL_SELF_CARE", liveFullSelfCare.get().toString())
            buildConfigField("String", "SELF_CARE_TLS_SPKI_SHA256", "\"${selfCareTlsSpkiSha256.get()}\"")
            proguardFile("production-rules.pro")
        }
    }

    buildTypes.configureEach {
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
    }

    buildFeatures {
        buildConfig = true
        resValues = true
        compose = true
    }

    // Preserve the published native binaries, including the pinned Longfellow payload.
    packaging.jniLibs.keepDebugSymbols += setOf("**/libandroidx.graphics.path.so", "**/libzkp.so")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Shared test-only mdoc issuer / LoTE fixtures (public wallet-core APIs only).
    sourceSets["test"].kotlin.directories.add("../src/testFixtures/kotlin")
}

androidComponents {
    beforeVariants(selector().withFlavor("environment" to "production")) {
        // The out-of-module wallet core still contains unused synthetic implementations.
        it.isMinifyEnabled = true
        it.shrinkResources = true
    }

    beforeVariants(selector().withFlavor("environment" to "production").withBuildType("release")) {
        // AGP enables JVM host tests by default for debug variants only.
        it.hostTests.getValue("UnitTest").enable = true
    }

    onVariants { variant ->
        val production = variant.productFlavors.any { it.second == "production" }
        if (production) {
            val include = """[{\"include\": \"https://${productionSelfCareDomain.get()}/.well-known/assetlinks.json\"}]"""
            variant.resValues.put(variant.makeResValueKey("string", "self_care_asset_statements"), com.android.build.api.variant.ResValue(include))
        }
        val provision = tasks.register<ProvisionTrustAssets>("provision${variant.name.replaceFirstChar(Char::uppercase)}TrustAssets") {
            sourcePath.set(if (production) trustAnchorsDir else syntheticTrustAnchorsDir)
            packagePath.set("bg/openwallet/wallet/trust")
            fileNames.set(listOf(WALLET_OPERATOR_ANCHORS, "wallet-trust-list.jws"))
            outputDirectory.set(layout.buildDirectory.dir("generated/bgowTrust/${variant.name}"))
        }
        variant.sources.resources?.addGeneratedSourceDirectory(provision, ProvisionTrustAssets::outputDirectory)
    }

    onVariants(selector().withFlavor("environment" to "production").withBuildType("release")) { variant ->
        tasks.register<VerifyProductionBinaryBoundary>("verifyProductionBinaryBoundary") {
            group = "verification"
            description = "Checks the DEX classes, native prover, and compiled policy in the production release APK."
            apkDirectory.set(variant.artifacts.get(SingleArtifact.APK))
            artifactsLoader.set(variant.artifacts.getBuiltArtifactsLoader())
            aapt2.set(sdkComponents.sdkDirectory.map { it.file("build-tools/$walletBuildTools/aapt2") })
        }
    }
}

// Distributable production builds must embed the operator anchors that verify the signed trust list.
val verifyProductionTrustAnchors = tasks.register<VerifyTrustAnchorsProvisioned>("verifyProductionTrustAnchors") {
    group = "verification"
    description = "Fails production release packaging when the LoTE operator anchors are not provisioned."
    sourcePath.set(trustAnchorsDir)
    requiredFiles.set(listOf(WALLET_OPERATOR_ANCHORS))
    allowMissing.set(allowMissingTrustAnchors)
}
tasks.matching { it.name == "assembleProductionRelease" || it.name == "bundleProductionRelease" }.configureEach {
    dependsOn(verifyProductionTrustAnchors)
}

// Multipaz's SecureArea UI is unused. Wallet signing uses the platform BiometricPrompt.
configurations.configureEach {
    exclude(group = "androidx.biometric", module = "biometric")
}

dependencies {
    implementation(project(":wallet-core"))
    implementation(libs.multipaz.longfellow.android)
    implementation(libs.multipaz.android)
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

tasks.withType<Test>().configureEach {
    inputs.dir(layout.projectDirectory.dir("src/main"))
    systemProperty("wallet.mainSources", layout.projectDirectory.dir("src/main").asFile.absolutePath)
    if (name.contains("Production")) inputs.dir(layout.projectDirectory.dir("src/production"))
}

abstract class VerifyProductionBinaryBoundary @Inject constructor(
    private val execOperations: ExecOperations,
) : DefaultTask() {
    @get:InputDirectory
    abstract val apkDirectory: DirectoryProperty

    @get:InputFile
    abstract val aapt2: RegularFileProperty

    @get:Internal
    abstract val artifactsLoader: Property<BuiltArtifactsLoader>

    @TaskAction
    fun verify() {
        val artifacts = checkNotNull(artifactsLoader.get().load(apkDirectory.get())) {
            "Production APK metadata not found"
        }
        check(artifacts.applicationId == "bg.openwallet.wallet")
        val apk = File(artifacts.elements.single().outputFile)
        check(apk.isFile) { "Missing production APK: $apk" }
        logger.lifecycle("Inspecting production APK: $apk")

        val forbidden = listOf(
            "/demo/", ".demo.", "SyntheticDemoGateway", "SyntheticFullGateway",
            "DemoActivation", "DemoCatalogue", "DemoCrypto", "DemoFullPresentation",
            "DemoHistoryCodec", "DemoIssuance", "DemoMdoc", "DemoMigration", "DemoPayment",
            "DemoPresentation", "DemoSigning", "DemoStorage", "DemoIssuer", "DemoCbor", "SyntheticCorePrimitives",
            "SyntheticCapture", "ALLOW_SYNTHETIC_CAPTURE", "SyntheticOpaqueKeyAdapter",
            "SyntheticDeviceSigningClient", "SyntheticTransport", "SyntheticLoopback", "EncryptedDemoStorage",
            "SyntheticLeafOptions", "SyntheticLeafPurpose", "SyntheticTransferCredential", "org/junit/",
            "10.0.2.2", "127.0.0.1", "synthetic-test.pdf",
        )
        val required = setOf(
            "Lbg/openwallet/wallet/ProductionWalletEntrypoint;",
            "Lbg/openwallet/wallet/WalletGatewayFactory;",
            "Lbg/openwallet/wallet/AndroidKeystorePhysicalBridge;",
            "Lbg/openwallet/wallet/AndroidHardwareKeyStore;",
            "Lbg/openwallet/wallet/PlatformRecoveryRegistrar;",
            "Lbg/openwallet/wallet/net/LiveWalletHttpGateway;",
            "Lbg/openwallet/wallet/storage/EncryptedWalletStorage;",
            "Lbg/openwallet/wallet/zkp/LongfellowAndroidProver;",
        )
        val classes = mutableSetOf<String>()
        val fields = mutableSetOf<Pair<String, String>>()
        val liveGateway = "Lbg/openwallet/wallet/net/LiveWalletHttpGateway;"
        val hits = mutableSetOf<String>()
        ZipFile(apk).use { zip ->
            val dexFiles = zip.entries().asSequence()
                .filter { it.name.endsWith(".dex") }
                .toList()
            check(dexFiles.any { it.name == "classes.dex" }) { "APK has no primary DEX" }
            for (entry in dexFiles) {
                val dex = DexIndex(zip.getInputStream(entry).use { it.readBytes() })
                val strings = dex.strings()
                classes += dex.classes(strings)
                fields += dex.fields(strings, liveGateway)
                if ("482619" in strings) hits += "${entry.name}: synthetic test PIN"
                for (marker in forbidden) {
                    if (strings.any { marker in it }) hits += "${entry.name}: $marker"
                }
                logger.lifecycle("${entry.name}: ${dex.classCount} class definitions, ${strings.size} strings")
            }
            val libraries = zip.entries().asSequence().map { it.name }.filter { it.endsWith("/libzkp.so") }.toSet()
            check(libraries == setOf("lib/arm64-v8a/libzkp.so", "lib/x86_64/libzkp.so")) {
                "Unexpected native Longfellow payloads: $libraries"
            }
        }
        check(hits.isEmpty()) { "Forbidden production DEX markers: ${hits.sorted().joinToString()}" }
        check(classes.containsAll(required)) { "Missing production class definitions: ${required - classes}" }
        check(fields.containsAll(setOf(
            "physicalWalletKeys" to "Lbg/openwallet/wallet/AndroidHardwareKeyStore;",
            "recoveryRegistrar" to "Lbg/openwallet/wallet/net/LiveRecoveryRegistrar;",
            "fullSelfCareRegistrar" to "Lbg/openwallet/wallet/net/LiveRecoveryRegistrar;",
            "signingKeys" to "Lbg/openwallet/androidwallet/PhysicalAndroidKeyBridge;",
            "ageProver" to "Lbg/openwallet/wallet/zkp/AgePredicateProver;",
        ))) { "Missing hardware keys, passkey recovery, physical signing or native proof wiring in the live gateway: $fields" }

        val manifest = xmlTree(apk, "AndroidManifest.xml")
        check(manifest.any { it.startsWith("A: package=\"bg.openwallet.wallet\"") })
        check(androidAttribute(manifest, "usesCleartextTraffic") == "false")
        check(androidAttribute(manifest, "debuggable", required = false) in listOf(null, "false"))

        // Resolve the manifest's compiled resource reference, including all resource configurations.
        val configId = checkNotNull(androidAttribute(manifest, "networkSecurityConfig")).removePrefix("@")
        check(configId.matches(Regex("0x[0-9a-f]{8}")))
        val resources = dump(apk, "resources")
        val config = resources.dropWhile { !it.startsWith("resource $configId ") }
        check(config.firstOrNull()?.startsWith("resource $configId xml/network_security_config") == true)
        val files = config.drop(1).takeWhile { !it.startsWith("resource ") && !it.startsWith("type ") }
            .filter { it.contains("(file)") }
        val configFile = files.single().substringAfter("(file) ").substringBefore(" type=")
        val network = xmlTree(apk, configFile).map { it.substringBefore(" (line=").substringBefore(" (Raw:") }
        check(network == listOf(
            "E: network-security-config",
            "E: base-config",
            "A: cleartextTrafficPermitted=false",
            "E: trust-anchors",
            "E: certificates",
            "A: src=\"system\"",
        )) { "Unexpected compiled network security policy: $network" }

        logger.lifecycle("Production binary boundary PASS: 0 forbidden DEX markers, ${required.size} required classes, " +
            "hardware wallet keys, passkey recovery, physical signing and native proof wiring, arm64-v8a and x86_64 libzkp.so, " +
            "bg.openwallet.wallet, HTTPS only, system CAs only.")
    }

    private fun androidAttribute(tree: List<String>, name: String, required: Boolean = true): String? {
        val entries = tree.filter { it.startsWith("A: http://schemas.android.com/apk/res/android:$name(") }
        if (entries.isEmpty() && !required) return null
        return entries.single().substringAfter(")=")
    }

    private fun xmlTree(apk: File, entry: String) = dump(apk, "xmltree", "--file", entry)
        .filter { it.startsWith("E: ") || it.startsWith("A: ") || it.startsWith("T: ") }

    private fun dump(apk: File, mode: String, vararg arguments: String): List<String> {
        val output = ByteArrayOutputStream()
        execOperations.exec {
            commandLine(aapt2.get().asFile, "dump", mode, apk, *arguments)
            standardOutput = output
        }
        return output.toString(Charsets.UTF_8).lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
    }

    /** Looks up class definitions by descriptor and inspects every DEX string, including literals. */
    private class DexIndex(private val bytes: ByteArray) {
        private val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        init {
            check(bytes.size >= 112 && String(bytes, 0, 8, Charsets.US_ASCII).matches(Regex("dex\\n0(3[5-9]|40)\\x00")) &&
                int(32) == bytes.size && int(36) == 112 && int(40) == 0x12345678) { "Invalid or unsupported DEX header" }
        }

        private val stringCount = int(56)
        private val stringIds = table(int(60), stringCount, 4)
        private val typeCount = int(64)
        private val typeIds = table(int(68), typeCount, 4)
        private val fieldCount = int(80)
        private val fieldIds = table(int(84), fieldCount, 8)
        val classCount = int(96)
        private val classDefs = table(int(100), classCount, 32)

        fun strings() = List(stringCount) { index ->
            var offset = int(stringIds + 4 * index)
            check(offset in 112 until bytes.size)
            val length = (0..4).firstOrNull { bytes[offset++].toInt() and 0x80 == 0 }
            check(length != null) { "Invalid DEX ULEB128 string length" }
            val start = offset
            while (offset < bytes.size && bytes[offset] != 0.toByte()) offset++
            check(offset < bytes.size) { "Unterminated DEX string" }
            // Forbidden markers and class descriptors are ASCII, which is unchanged in modified UTF-8.
            String(bytes, start, offset - start, Charsets.ISO_8859_1)
        }

        fun classes(strings: List<String>) = List(classCount) { index ->
            type(strings, int(classDefs + 32 * index))
        }

        fun fields(strings: List<String>, owner: String) = buildSet {
            for (index in 0 until fieldCount) {
                val offset = fieldIds + 8 * index
                if (type(strings, ushort(offset)) == owner) {
                    add(strings[int(offset + 4)] to type(strings, ushort(offset + 2)))
                }
            }
        }

        private fun type(strings: List<String>, index: Int): String {
            check(index in 0 until typeCount)
            return strings[int(typeIds + 4 * index)]
        }

        private fun ushort(offset: Int): Int = buffer.getShort(offset).toInt() and 0xffff

        private fun table(offset: Int, count: Int, width: Int): Int {
            check(count >= 0 && (count == 0 || offset >= 112 && offset + count.toLong() * width <= bytes.size)) {
                "Invalid DEX table"
            }
            return offset
        }

        private fun int(offset: Int): Int = buffer.getInt(offset)
    }
}

/**
 * Copies the production trust anchors (operator anchors, signed trust list) from
 * `-PbgowTrustAnchorsDir` / `BGOW_TRUST_ANCHORS_DIR` into a generated Java-resources directory
 * under the package path the runtime reads them from. Every file is validated before packaging:
 * `.base64` files must contain only base64 DER X.509 certificates, `.jws` files a compact JWS.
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
        fun validate(name: String, text: String) {
            if (name.endsWith(".base64")) {
                val factory = CertificateFactory.getInstance("X.509")
                val certificates = text.lineSequence().map { line -> line.filterNot(Char::isWhitespace) }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .map { factory.generateCertificate(Base64.getDecoder().decode(it).inputStream()) }
                    .toList()
                require(certificates.isNotEmpty()) { "$name contains no certificates" }
            } else if (name.endsWith(".jws")) {
                val parts = text.trim().split('.')
                require(parts.size == 3 && parts.all { it.matches(Regex("[A-Za-z0-9_-]+")) }) { "$name is not a compact JWS" }
            }
        }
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
