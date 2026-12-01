plugins {
    id("com.android.library")
}

configure<com.android.build.api.dsl.LibraryExtension> {
    namespace = "bg.openwallet.androidwallet"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig { minSdk = 29 }

    flavorDimensions += "environment"
    productFlavors {
        create("synthetic") { dimension = "environment" }
        create("production") { dimension = "environment" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Build the shared wallet core for Android without changing the root JVM variant.
    sourceSets["main"].kotlin.directories.add("../../src/main/kotlin")
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}
