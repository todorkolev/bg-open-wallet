plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose)
}

val keyLane = providers.gradleProperty("bgowKeyLane").orElse("synthetic").get()
require(keyLane in setOf("synthetic", "physical")) { "bgowKeyLane must be synthetic or physical." }

val runSuffix = providers.gradleProperty("bgowRunSuffix")
val walletApplicationId = runSuffix.map { suffix ->
    require(suffix.matches(Regex("[0-9a-f]{32}"))) {
        "bgowRunSuffix must be the 32 lowercase hexadecimal digits of the run-scoped identity."
    }
    "bg.openwallet.synthetic.r$suffix.wallet"
}.orElse("bg.openwallet.synthetic.wallet")

android {
    namespace = "bg.openwallet.synthetic.wallet"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = walletApplicationId.get()
        if (keyLane == "physical") applicationIdSuffix = ".physical"
        buildConfigField("boolean", "PHYSICAL_KEY_LANE", (keyLane == "physical").toString())
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-synthetic"
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    // Preserve the published native binaries, including the pinned Longfellow payload.
    packaging.jniLibs.keepDebugSymbols += setOf("**/libandroidx.graphics.path.so", "**/libzkp.so")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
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
}
