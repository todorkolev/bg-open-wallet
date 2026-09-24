plugins {
    base
}

// The issuer ABCA client-attestation extension keeps the local compatibility
// anchor Keycloak 26.6.2 / JDK 21 / Kotlin 2.3.10 selected at
// docs/architecture/implementation-technology-stack.md:1527. BGOW-001.130
// registers and executable-probes that bounded build line; the hardened ABCA
// implementation remains BGOW-001.154.
val keycloakJdk21 = file("/toolchains/keycloak-jdk21")
val boundarySource = layout.buildDirectory.file("generated/keycloak-boundary/AbcaBoundary.kt")
val boundaryClasses = layout.buildDirectory.dir("classes/keycloak-boundary")

val keycloakExtension by configurations.creating {
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
        attribute(
            TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE,
            objects.named(TargetJvmEnvironment.STANDARD_JVM),
        )
    }
}
val keycloakCompiler by configurations.creating

dependencies {
    keycloakExtension(libs.kotlin.stdlib.keycloak)
    keycloakExtension(libs.keycloak.server.spi)
    keycloakExtension(libs.keycloak.server.spi.private)
    keycloakCompiler(libs.kotlin.compiler.embeddable.keycloak)
}

val abcaExtensionClosure by tasks.registering {
    group = "verification"
    description = "Resolves the bounded JDK 21 / Kotlin 2.3.10 issuer ABCA extension closure"
    inputs.files(keycloakExtension, keycloakCompiler)
    val keycloakVersion = libs.versions.keycloak.get()
    val kotlinVersion = libs.versions.keycloakKotlin.get()
    doLast {
        val runtimeNames = keycloakExtension.files.map { it.name }.sorted()
        val compilerNames = keycloakCompiler.files.map { it.name }.sorted()
        for (expected in listOf(
            "kotlin-stdlib-$kotlinVersion.jar",
            "keycloak-server-spi-$keycloakVersion.jar",
            "keycloak-server-spi-private-$keycloakVersion.jar",
        )) {
            check(expected in runtimeNames) { "ABCA_EXTENSION_COORDINATE_ABSENT: $expected in $runtimeNames" }
        }
        check(compilerNames.count { it == "kotlin-compiler-embeddable-$kotlinVersion.jar" } == 1) {
            "ABCA_KOTLIN_COMPILER_ABSENT: kotlin-compiler-embeddable-$kotlinVersion.jar in $compilerNames"
        }
        check((runtimeNames + compilerNames).none { it.contains("-2.4.0") }) {
            "ABCA_KOTLIN_LINE_CROSSED: the application Kotlin line is not this extension's line"
        }
    }
}

val generateAbcaBoundarySource by tasks.registering {
    outputs.file(boundarySource)
    doLast {
        boundarySource.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                """package bg.openwallet.services.pidprovider.abca

                    fun main() {
                        check(System.getProperty("java.specification.version") == "21") {
                            "ABCA_JDK_LINE_CROSSED"
                        }
                        println("keycloak_boundary=abca jdk=21 kotlin=2.3.10 jvm_target=21")
                    }
                """.trimIndent() + "\n",
            )
        }
    }
}

val compileAbcaBoundary by tasks.registering(Exec::class) {
    group = "build"
    description = "Compiles the empty ABCA extension boundary with JDK 21 and Kotlin 2.3.10"
    dependsOn(generateAbcaBoundarySource)
    inputs.files(boundarySource, keycloakExtension, keycloakCompiler)
    outputs.dir(boundaryClasses)
    doFirst {
        val kotlinVersion = libs.versions.keycloakKotlin.get()
        val names = keycloakCompiler.files.map { it.name }
        check(names.count { it == "kotlin-compiler-embeddable-$kotlinVersion.jar" } == 1) {
            "ABCA_KOTLIN_COMPILER_ABSENT: $names"
        }
        check(names.none { it.contains("-2.4.0") }) { "ABCA_KOTLIN_LINE_CROSSED: $names" }
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", keycloakCompiler.asPath,
            "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", keycloakExtension.asPath,
            "-d", boundaryClasses.get().asFile.absolutePath,
            "-jvm-target", "21",
            boundarySource.get().asFile.absolutePath,
        )
    }
    doLast {
        val bytecode = boundaryClasses.get().file("bg/openwallet/services/pidprovider/abca/AbcaBoundaryKt.class").asFile.readBytes()
        val major = ((bytecode[6].toInt() and 0xff) shl 8) or (bytecode[7].toInt() and 0xff)
        check(major == 65) { "ABCA_JVM_TARGET_DRIFT: class major=$major" }
    }
}

val runAbcaBoundary by tasks.registering(Exec::class) {
    group = "verification"
    description = "Executes the compiled empty ABCA extension boundary on the accepted JDK 21"
    dependsOn(compileAbcaBoundary)
    doFirst {
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", files(boundaryClasses, keycloakExtension).asPath,
            "bg.openwallet.services.pidprovider.abca.AbcaBoundaryKt",
        )
    }
}

val abcaExtensionCheck = tasks.named("check") {
    dependsOn(abcaExtensionClosure, runAbcaBoundary)
}

rootProject.tasks.named("check") {
    dependsOn(abcaExtensionCheck)
}
