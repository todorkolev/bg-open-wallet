plugins { id("com.android.library") version "9.2.1" }

android {
    namespace = "bg.openwallet.probe.library"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    defaultConfig { minSdk = 29 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}

dependencies { api("org.multipaz:multipaz-longfellow-android:0.100.0") }
