plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val rawJavaSources = fileTree(moduleRoot.resolve("src/main/java")) {
    include("**/*.java")
    exclude("**/BrokerEnvironment.java")
}
val rawClasses = layout.buildDirectory.dir("classes/raw-java")
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val clientSources = files(
    "src/main/kotlin/bg/openwallet/infra/keys/OpaqueKeyOperations.kt",
    "src/main/kotlin/bg/openwallet/infra/keys/WorkloadSvid.kt",
    "src/main/kotlin/bg/openwallet/infra/keys/BrokerRpc.kt",
)
val clientClasses = layout.buildDirectory.dir("classes/client")
val clientEnvironmentSource = file("src/main/java/bg/openwallet/infra/keys/BrokerEnvironment.java")
val clientEnvironmentClasses = layout.buildDirectory.dir("classes/client-environment")

val testRuntime by configurations.creating

dependencies {
    testRuntime("org.yaml:snakeyaml:2.6")
}

val compileClientEnvironment by tasks.registering(Exec::class) {
    inputs.file(clientEnvironmentSource)
    outputs.dir(clientEnvironmentClasses)
    commandLine("javac", "-d", clientEnvironmentClasses.get().asFile, clientEnvironmentSource)
}

val compileRawJava by tasks.registering(Exec::class) {
    dependsOn(compileClientEnvironment)
    group = "build"
    description = "Compiles the pinned-JDK raw PKCS#11 adapter"
    inputs.files(rawJavaSources, clientEnvironmentClasses)
    outputs.dir(rawClasses)
    doFirst {
        commandLine(
            "javac", "--add-modules", "jdk.crypto.cryptoki",
            "--add-exports", "jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED",
            "-classpath", clientEnvironmentClasses.get().asFile.absolutePath,
            "-d", rawClasses.get().asFile.absolutePath,
            *rawJavaSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
        rawClasses.get().asFile.mkdirs()
    }
}

val compileKotlin by tasks.registering(JavaExec::class) {
    dependsOn(compileRawJava)
    group = "build"
    description = "Compiles the typed OPS-KEYS implementation with the pinned build-image compiler"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, rawClasses, clientEnvironmentClasses)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(kotlinRuntime, rawClasses, clientEnvironmentClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
    doLast {
        // Other first-party modules consume the main output as a class directory.
        copy {
            from(clientEnvironmentClasses)
            into(mainClasses)
        }
    }
}

val compileClientKotlin by tasks.registering(JavaExec::class) {
    dependsOn(compileClientEnvironment)
    group = "build"
    description = "Compiles the deployable opaque mTLS client without a key-material implementation"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(clientSources, clientEnvironmentClasses)
    outputs.dir(clientClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(kotlinRuntime, clientEnvironmentClasses).asPath,
            "-d", clientClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *clientSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val clientJar by tasks.registering(Jar::class) {
    dependsOn(compileClientKotlin)
    archiveBaseName.set("ops-keys-client")
    archiveVersion.set("")
    destinationDirectory.set(layout.buildDirectory.dir("libs"))
    from(clientClasses)
    from(clientEnvironmentClasses)
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the OPS-KEYS Kotlin tests"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, rawClasses, kotlinRuntime, testRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val opsKeysTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs tests directly against the compiled OPS-KEYS Kotlin implementation"
    dependsOn(compileTestKotlin, clientJar)
    mainClass.set("bg.openwallet.infra.keys.OpsKeysTestKt")
    classpath = files(testClasses, mainClasses, rawClasses, kotlinRuntime, testRuntime)
    jvmArgs("--add-modules=jdk.crypto.cryptoki", "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED")
    workingDir(moduleRoot)
}

// Post-compilation half of the AC #2 guard: scans exactly the class directories that the compileKotlin task of every
// registered component (and of every Gradle project nested below one) wrote, after all of them have run.
// A project counts as registered by its REAL directory (the sealed lane's mirror directories carry no COMPONENT.yaml above a nested project).
// Every project with a compileKotlin task is exactly one of: registered or nested below a registered component (scanned), or a non-deployable
// integration harness (AC #2 allows it); any other location fails the build instead of being skipped.
val registeredCompiles = provider {
    rootProject.getTasksByName("compileKotlin", true).mapNotNull { task ->
        val sub = task.project
        val real = sub.projectDir.resolve("build.gradle.kts").canonicalFile.parentFile
        when {
            sub == project -> null
            generateSequence(real) { it.parentFile }.any { it.resolve("COMPONENT.yaml").isFile } -> task to real
            // The harness exception is by the directory the settings declare (in the sealed lane the root build file is a copy, not a link).
            sub.projectDir.relativeTo(rootProject.projectDir).invariantSeparatorsPath.startsWith("integration/") -> null
            else -> throw GradleException("Gradle project ${sub.path} (${real}) is neither below a registered component nor an integration harness")
        }
    }
}

val opsKeysCompiledBoundary by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Fails if the compiled main classes of any registered component reference the in-process broker"
    dependsOn(compileTestKotlin)
    dependsOn(registeredCompiles.map { compiles -> compiles.map { it.first } })
    mainClass.set("bg.openwallet.infra.keys.CompiledBoundaryKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
    argumentProviders.add(CommandLineArgumentProvider {
        registeredCompiles.get().flatMap { (task, real) ->
            val state = if (task.state.skipped) "SKIPPED" else "RAN"
            task.outputs.files.files.map { "${it.absolutePath}|${real.absolutePath}|$state" }
        }.distinct().sorted()
    })
    workingDir(moduleRoot)
}

val opsKeysCheck = tasks.named("check") {
    dependsOn(opsKeysTest, opsKeysCompiledBoundary)
}

rootProject.tasks.named("check") {
    dependsOn(opsKeysCheck)
}
