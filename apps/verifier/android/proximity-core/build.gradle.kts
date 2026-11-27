plugins {
    id("com.android.library")
}

configure<com.android.build.api.dsl.LibraryExtension> {
    namespace = "bg.openwallet.synthetic.verifier.proximity"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig { minSdk = 29 }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Compile the original wallet protocol core directly. Keep the root JVM variant independent.
    sourceSets["main"].kotlin.directories.add("../../../android-wallet/src/main/kotlin")
}

dependencies {
    add("testImplementation", "junit:junit:4.13.2")
}
