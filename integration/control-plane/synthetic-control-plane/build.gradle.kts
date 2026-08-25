plugins {
    base
}

// This integration module compiles only against the build image's Kotlin
// runtime and the emitted classes of the three control-plane components it
// composes. It adds no external coordinate.
val opsKeys = evaluationDependsOn(":ops-keys")
val opsObservability = evaluationDependsOn(":ops-observability")
val opsEvidence = evaluationDependsOn(":ops-evidence")
val opsKeysMain = opsKeys.layout.buildDirectory.dir("classes/main")
val opsObservabilityMain = opsObservability.layout.buildDirectory.dir("classes/main")
val opsEvidenceMain = opsEvidence.layout.buildDirectory.dir("classes/main")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val componentCompiles = listOf(
    opsKeys.tasks.named("compileKotlin"),
    opsObservability.tasks.named("compileKotlin"),
    opsEvidence.tasks.named("compileKotlin"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the synthetic control-plane composition"
    dependsOn(componentCompiles)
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
            "-classpath", files(opsKeysMain, opsObservabilityMain, opsEvidenceMain, kotlinRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the synthetic control-plane integration tests"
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
            "-classpath", files(mainClasses, opsKeysMain, opsObservabilityMain, opsEvidenceMain, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val controlPlaneTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Verifies the committed synthetic control-plane composition"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.controlplane.ControlPlaneTestKt")
    classpath = files(testClasses, mainClasses, opsKeysMain, opsObservabilityMain, opsEvidenceMain, kotlinRuntime)
    workingDir(moduleRoot)
    environment("BGOW_CONTROL_PLANE_TEST_FILTER", "")
}

val controlPlaneMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered synthetic control-plane mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.controlplane.ControlPlaneTestKt")
    classpath = files(testClasses, mainClasses, opsKeysMain, opsObservabilityMain, opsEvidenceMain, kotlinRuntime)
    workingDir(moduleRoot)
}

val controlPlaneCheck = tasks.named("check") {
    dependsOn(controlPlaneTest)
}

rootProject.tasks.named("check") {
    dependsOn(controlPlaneCheck)
}
