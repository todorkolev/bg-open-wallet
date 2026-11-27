import java.security.MessageDigest

plugins {
    base
}

// The issuer ABCA client-attestation extension keeps the local compatibility
// anchor Keycloak 26.6.2 / JDK 21 / Kotlin 2.3.10 selected at
// docs/architecture/implementation-technology-stack.md:1527. BGOW-001.130
// registers and executable-probes that bounded build line.
val keycloakJdk21 = file(providers.gradleProperty("keycloakJdk21").getOrElse("/toolchains/keycloak-jdk21"))
val keycloakServerLibraries = file(providers.gradleProperty("keycloakServerLibraries").getOrElse("/opt/keycloak/lib/lib/main"))
val serverApi = files(listOf("core", "common", "services").map {
    keycloakServerLibraries.resolve("org.keycloak.keycloak-$it-${libs.versions.keycloak.get()}.jar")
}) + fileTree(keycloakServerLibraries) {
    include("jakarta.ws.rs.jakarta.ws.rs-api-*.jar", "com.fasterxml.jackson.core.jackson-*.jar")
}
val testDatabase = fileTree(keycloakServerLibraries) { include("org.postgresql.postgresql-*.jar") }
val providerSources = fileTree("src/main/kotlin") { include("**/*.kt") }
val testSources = fileTree("src/test/kotlin") { include("**/*.kt") }
val providerClasses = layout.buildDirectory.dir("classes/abca-provider")
val testClasses = layout.buildDirectory.dir("classes/abca-provider-test")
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

val compileAbcaProvider by tasks.registering(Exec::class) {
    group = "build"
    inputs.files(providerSources, keycloakExtension, keycloakCompiler, serverApi)
    outputs.dir(providerClasses)
    doFirst {
        check(serverApi.files.all { it.isFile }) { "Set keycloakServerLibraries to lib/lib/main from the pinned server image" }
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", keycloakCompiler.asPath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect", "-jvm-target", "21",
            "-classpath", files(serverApi, keycloakExtension).asPath,
            "-d", providerClasses.get().asFile.absolutePath,
            *providerSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val abcaProviderJar by tasks.registering(Jar::class) {
    dependsOn(compileAbcaProvider)
    archiveBaseName.set("extension-abca-keycloak")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from(providerClasses, "src/main/resources")
}

val abcaProviderSources by tasks.registering(Jar::class) {
    archiveBaseName.set("extension-abca-keycloak")
    archiveClassifier.set("sources")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from("src/main")
}

val abcaProviderInputs by tasks.registering {
    description = "Records SHA-256 inputs for the provider SBOM and build provenance"
    dependsOn(abcaProviderSources)
    val configurationInputs = files(
        keycloakExtension, keycloakCompiler, serverApi,
        keycloakJdk21.resolve("release"), abcaProviderSources.flatMap { it.archiveFile },
    )
    inputs.files(configurationInputs)
    val manifest = layout.buildDirectory.file("evidence/abca-extension-inputs.tsv")
    outputs.file(manifest)
    doLast {
        val output = manifest.get().asFile
        output.parentFile.mkdirs()
        output.writeText(configurationInputs.files.sortedBy { it.name }.joinToString("\n", "input\tsha256\n", "\n") {
            val digest = MessageDigest.getInstance("SHA-256")
            it.inputStream().buffered().use { stream ->
                val buffer = ByteArray(65536)
                while (true) {
                    val length = stream.read(buffer)
                    if (length < 0) break
                    digest.update(buffer, 0, length)
                }
            }
            "${it.name}\t${digest.digest().joinToString("") { byte -> "%02x".format(byte) }}"
        })
    }
}

tasks.named("assemble") { dependsOn(abcaProviderJar, abcaProviderInputs) }

val compileAbcaProviderTest by tasks.registering(Exec::class) {
    dependsOn(compileAbcaProvider)
    inputs.files(testSources, providerClasses, keycloakExtension, keycloakCompiler, serverApi, testDatabase)
    outputs.dir(testClasses)
    doFirst {
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", keycloakCompiler.asPath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect", "-jvm-target", "21",
            "-classpath", files(providerClasses, keycloakExtension, serverApi, testDatabase).asPath,
            "-Xfriend-paths=${providerClasses.get().asFile.absolutePath}",
            "-d", testClasses.get().asFile.absolutePath,
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val abcaProviderTest by tasks.registering(Exec::class) {
    group = "verification"
    dependsOn(compileAbcaProviderTest, abcaProviderJar)
    doFirst {
        val databaseArgs = providers.gradleProperty("abcaTestJdbcUrl").orNull
            ?.let { listOf("-Dbgow.abca.test.jdbc=$it") }.orEmpty()
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath, *databaseArgs.toTypedArray(),
            "-cp", files(testClasses, abcaProviderJar.flatMap { it.archiveFile }, keycloakExtension, serverApi, testDatabase).asPath,
            "bg.openwallet.services.pidprovider.abca.AbcaTestKt",
        )
    }
}

val abcaExtensionCheck = tasks.named("check") {
    dependsOn(abcaExtensionClosure, runAbcaBoundary, abcaProviderTest)
}

rootProject.tasks.named("check") {
    dependsOn(abcaExtensionCheck)
}
