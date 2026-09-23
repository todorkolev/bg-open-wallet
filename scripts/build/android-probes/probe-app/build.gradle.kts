plugins {
    id("com.android.application") version "9.2.1"
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.0"
}

android {
    namespace = "bg.openwallet.probe.app"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    defaultConfig { applicationId = "bg.openwallet.probe.app"; minSdk = 29; targetSdk = 37; versionCode = 1; versionName = "1" }
    buildFeatures { compose = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}

dependencies {
    implementation(project(":probe-library"))
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.compose.ui:ui:1.12.1")
    implementation("androidx.compose.material3:material3:1.4.0")
    implementation("org.multipaz:multipaz-longfellow-android:0.100.0")
}
