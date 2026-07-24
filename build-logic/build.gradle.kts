plugins {
    `java-gradle-plugin`
}

group = "bg.openwallet.buildlogic"
version = "1.0.0"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Werror", "-Xlint:all,-processing"))
}

gradlePlugin {
    plugins {
        create("bgowFoundation") {
            id = "bg.openwallet.foundation"
            implementationClass = "bg.openwallet.buildlogic.BgowFoundationPlugin"
            displayName = "BG Open Wallet foundation checks"
            description = "Fail-closed checks for the empty B10 build skeleton"
        }
    }
}
