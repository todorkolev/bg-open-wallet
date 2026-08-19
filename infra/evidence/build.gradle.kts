plugins {
    base
}

// OPS-EVIDENCE compiles against the build image's own kotlin-stdlib and declares
// no external coordinate, exactly like `:ops-keys` and `:ops-observability`.
// SHA-256, ES256, DSSE PAE and RFC 8785 JCS are all JDK-only, so neither
// `gradle/libs.versions.toml` nor `gradle/verification-metadata.xml` changes.
//
// The typed OPS-KEYS broker is the sole general cryptographic caller in this
// profile, so the evidence runtime consumes `:ops-keys` main classes rather than
// re-implementing signing. `:ops-keys` is not modified by this module.
val opsKeys = evaluationDependsOn(":ops-keys")
val opsKeysMainClasses = opsKeys.layout.buildDirectory.dir("classes/main")
val opsKeysCompile = opsKeys.tasks.named("compileKotlin")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the typed OPS-EVIDENCE implementation with the pinned build-image compiler"
    dependsOn(opsKeysCompile)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(opsKeysMainClasses, kotlinRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the OPS-EVIDENCE Kotlin tests"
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
            "-classpath", files(mainClasses, opsKeysMainClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val opsEvidenceTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs tests directly against the compiled OPS-EVIDENCE Kotlin implementation"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.infra.evidence.OpsEvidenceTestKt")
    classpath = files(testClasses, mainClasses, opsKeysMainClasses, kotlinRuntime)
    workingDir(moduleRoot)
}

val opsEvidenceCheck = tasks.named("check") {
    dependsOn(opsEvidenceTest)
}

rootProject.tasks.named("check") {
    dependsOn(opsEvidenceCheck)
}
