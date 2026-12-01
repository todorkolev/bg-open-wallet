plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose)
}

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
        versionName = "0.1.0-synthetic"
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

tasks.withType<Test>().configureEach {
    inputs.dir(layout.projectDirectory.dir("src/main"))
    inputs.dir(layout.projectDirectory.dir("proximity-core/src/main"))
    systemProperty("verifier.mainSources", layout.projectDirectory.dir("src/main").asFile.absolutePath)
}
