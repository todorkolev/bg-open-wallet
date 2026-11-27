import java.security.MessageDigest

plugins {
    base
}

// The OPS-KEYS Keycloak KeyProvider/SignatureProvider fork keeps the local
// compatibility anchor Keycloak 26.6.2 / JDK 21 / Kotlin 2.3.10 selected at
// docs/architecture/implementation-technology-stack.md:1527. BGOW-001.130
// registers and executable-probes that bounded build line.
val keycloakJdk21 = file(providers.gradleProperty("keycloakJdk21").getOrElse("/toolchains/keycloak-jdk21"))
val keycloakServerLibraries = file(providers.gradleProperty("keycloakServerLibraries").getOrElse("/opt/keycloak/lib/lib/main"))
val serverApi = files(listOf(
    "org.keycloak.keycloak-core-${libs.versions.keycloak.get()}.jar",
    "org.keycloak.keycloak-common-${libs.versions.keycloak.get()}.jar",
    "org.keycloak.keycloak-services-${libs.versions.keycloak.get()}.jar",
).map(keycloakServerLibraries::resolve))
val serverTransport = fileTree(keycloakServerLibraries) {
    include("io.grpc.grpc-*.jar", "io.netty.netty-*.jar", "com.google.protobuf.protobuf-java-*.jar")
}
val providerSources = fileTree("src/main/kotlin") { include("**/*.kt") }
val testSources = fileTree("src/test/kotlin") { include("**/*.kt") }
val providerClasses = layout.buildDirectory.dir("classes/keycloak-provider")
val testClasses = layout.buildDirectory.dir("classes/keycloak-provider-test")
val boundarySource = layout.buildDirectory.file("generated/keycloak-boundary/OpsKeysBoundary.kt")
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
    keycloakExtension(libs.java.spiffe.core)
    keycloakCompiler(libs.kotlin.compiler.embeddable.keycloak)
}

val keycloakExtensionClosure by tasks.registering {
    group = "verification"
    description = "Resolves the bounded JDK 21 / Kotlin 2.3.10 OPS-KEYS Keycloak extension closure"
    inputs.files(keycloakExtension, keycloakCompiler)
    val keycloakVersion = libs.versions.keycloak.get()
    val kotlinVersion = libs.versions.keycloakKotlin.get()
    val spiffeVersion = libs.versions.javaSpiffe.get()
    doLast {
        val runtimeNames = keycloakExtension.files.map { it.name }.sorted()
        val compilerNames = keycloakCompiler.files.map { it.name }.sorted()
        for (expected in listOf(
            "kotlin-stdlib-$kotlinVersion.jar",
            "keycloak-server-spi-$keycloakVersion.jar",
            "keycloak-server-spi-private-$keycloakVersion.jar",
            "java-spiffe-core-$spiffeVersion.jar",
        )) {
            check(expected in runtimeNames) { "KEYCLOAK_EXTENSION_COORDINATE_ABSENT: $expected in $runtimeNames" }
        }
        check(compilerNames.count { it == "kotlin-compiler-embeddable-$kotlinVersion.jar" } == 1) {
            "KEYCLOAK_KOTLIN_COMPILER_ABSENT: kotlin-compiler-embeddable-$kotlinVersion.jar in $compilerNames"
        }
        check((runtimeNames + compilerNames).none { it.contains("-2.4.0") }) {
            "KEYCLOAK_KOTLIN_LINE_CROSSED: the application Kotlin line is not this extension's line"
        }
    }
}

val generateKeycloakBoundarySource by tasks.registering {
    outputs.file(boundarySource)
    doLast {
        boundarySource.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                """package bg.openwallet.infra.iam.keycloakopskeys

                    fun main() {
                        check(System.getProperty("java.specification.version") == "21") {
                            "KEYCLOAK_JDK_LINE_CROSSED"
                        }
                        println("keycloak_boundary=ops-keys jdk=21 kotlin=2.3.10 jvm_target=21")
                    }
                """.trimIndent() + "\n",
            )
        }
    }
}

val compileKeycloakBoundary by tasks.registering(Exec::class) {
    group = "build"
    description = "Compiles the empty OPS-KEYS extension boundary with JDK 21 and Kotlin 2.3.10"
    dependsOn(generateKeycloakBoundarySource)
    inputs.files(boundarySource, keycloakExtension, keycloakCompiler)
    outputs.dir(boundaryClasses)
    doFirst {
        val kotlinVersion = libs.versions.keycloakKotlin.get()
        val names = keycloakCompiler.files.map { it.name }
        check(names.count { it == "kotlin-compiler-embeddable-$kotlinVersion.jar" } == 1) {
            "KEYCLOAK_KOTLIN_COMPILER_ABSENT: $names"
        }
        check(names.none { it.contains("-2.4.0") }) { "KEYCLOAK_KOTLIN_LINE_CROSSED: $names" }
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
        val bytecode = boundaryClasses.get().file("bg/openwallet/infra/iam/keycloakopskeys/OpsKeysBoundaryKt.class").asFile.readBytes()
        val major = ((bytecode[6].toInt() and 0xff) shl 8) or (bytecode[7].toInt() and 0xff)
        check(major == 65) { "KEYCLOAK_JVM_TARGET_DRIFT: class major=$major" }
    }
}

val runKeycloakBoundary by tasks.registering(Exec::class) {
    group = "verification"
    description = "Executes the compiled empty OPS-KEYS extension boundary on the accepted JDK 21"
    dependsOn(compileKeycloakBoundary)
    doFirst {
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", files(boundaryClasses, keycloakExtension).asPath,
            "bg.openwallet.infra.iam.keycloakopskeys.OpsKeysBoundaryKt",
        )
    }
}

val compileKeycloakProvider by tasks.registering(Exec::class) {
    group = "build"
    inputs.files(providerSources, keycloakExtension, keycloakCompiler, serverApi, serverTransport)
    outputs.dir(providerClasses)
    doFirst {
        check(serverApi.files.all { it.isFile }) { "Set keycloakServerLibraries to lib/lib/main from the pinned server image" }
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", keycloakCompiler.asPath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect", "-jvm-target", "21",
            "-classpath", files(serverApi, serverTransport, keycloakExtension).asPath,
            "-d", providerClasses.get().asFile.absolutePath,
            *providerSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val keycloakProviderJar by tasks.registering(Jar::class) {
    dependsOn(compileKeycloakProvider)
    archiveBaseName.set("extension-keycloak-ops-keys-provider")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from(providerClasses, "src/main/resources")
}

val keycloakProviderSources by tasks.registering(Jar::class) {
    archiveBaseName.set("extension-keycloak-ops-keys-provider")
    archiveClassifier.set("sources")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from("src/main")
}

val keycloakProviderRuntime by tasks.registering(Sync::class) {
    dependsOn(keycloakProviderJar)
    from(keycloakProviderJar.flatMap { it.archiveFile })
    from(keycloakExtension) {
        // gRPC, Netty, protobuf and Bouncy Castle are supplied by the pinned server distribution.
        include("kotlin-stdlib-*.jar", "java-spiffe-core-*.jar", "commons-validator-*.jar")
    }
    into(layout.buildDirectory.dir("keycloak-providers"))
}

val keycloakProviderInputs by tasks.registering {
    description = "Records SHA-256 inputs for the provider SBOM and build provenance"
    dependsOn(keycloakProviderSources)
    val configurationInputs = files(
        keycloakExtension, keycloakCompiler, serverApi, serverTransport,
        keycloakJdk21.resolve("release"), keycloakProviderSources.flatMap { it.archiveFile },
    )
    inputs.files(configurationInputs)
    val manifest = layout.buildDirectory.file("evidence/keycloak-provider-inputs.tsv")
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

tasks.named("assemble") { dependsOn(keycloakProviderJar, keycloakProviderInputs) }

val compileKeycloakProviderTest by tasks.registering(Exec::class) {
    dependsOn(compileKeycloakProvider)
    inputs.files(testSources, providerClasses, keycloakExtension, keycloakCompiler, serverApi)
    outputs.dir(testClasses)
    doFirst {
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", keycloakCompiler.asPath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect", "-jvm-target", "21",
            "-classpath", files(providerClasses, keycloakExtension, serverApi).asPath,
            "-Xfriend-paths=${providerClasses.get().asFile.absolutePath}",
            "-d", testClasses.get().asFile.absolutePath,
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val keycloakProviderTest by tasks.registering(Exec::class) {
    group = "verification"
    dependsOn(compileKeycloakProviderTest, keycloakProviderJar)
    doFirst {
        commandLine(
            keycloakJdk21.resolve("bin/java").absolutePath,
            "-cp", files(testClasses, keycloakProviderJar.flatMap { it.archiveFile }, keycloakExtension, serverApi).asPath,
            "bg.openwallet.infra.iam.keycloakopskeys.WorkforceSignerTestKt",
        )
    }
}

val keycloakExtensionCheck = tasks.named("check") {
    dependsOn(keycloakExtensionClosure, runKeycloakBoundary, keycloakProviderTest)
}

rootProject.tasks.named("check") {
    dependsOn(keycloakExtensionCheck)
}
