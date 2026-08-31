plugins {
    base
}

val finalReview = evaluationDependsOn(":final-review")
val controlPlane = evaluationDependsOn(":synthetic-control-plane")
val trustPublication = evaluationDependsOn(":svc-trust")
val opsKeys = evaluationDependsOn(":ops-keys")
val opsObservability = evaluationDependsOn(":ops-observability")
val opsEvidence = evaluationDependsOn(":ops-evidence")

val finalReviewMain = finalReview.layout.buildDirectory.dir("classes/main")
val controlPlaneMain = controlPlane.layout.buildDirectory.dir("classes/main")
val trustPublicationMain = trustPublication.layout.buildDirectory.dir("classes/main")
val trustPublicationResources = trustPublication.layout.buildDirectory.dir("resources/main")
val opsKeysMain = opsKeys.layout.buildDirectory.dir("classes/main")
val opsObservabilityMain = opsObservability.layout.buildDirectory.dir("classes/main")
val opsEvidenceMain = opsEvidence.layout.buildDirectory.dir("classes/main")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val repositoryInputRoot = File("/workspace").takeIf { it.isDirectory } ?: rootProject.projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val dependencyClasspath = files(
    finalReviewMain,
    controlPlaneMain,
    trustPublicationMain,
    trustPublicationResources,
    trustPublication.configurations.named("componentRuntime"),
    opsKeysMain,
    opsObservabilityMain,
    opsEvidenceMain,
    kotlinRuntime,
)

val dependencyCompiles = listOf(
    finalReview.tasks.named("compileKotlin"),
    controlPlane.tasks.named("compileKotlin"),
    trustPublication.tasks.named("compileKotlin"),
    trustPublication.tasks.named("processResources"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the immutable release run-context activation module"
    dependsOn(dependencyCompiles)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", dependencyClasspath.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles release run-context driven and refusal tests"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, dependencyClasspath).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val runContextTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Drives release run-context activation and exact named refusals"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.runcontext.RunContextTestKt")
    classpath = files(testClasses, mainClasses, dependencyClasspath)
    workingDir(rootProject.projectDir)
    environment("BGOW_RUN_CONTEXT_TEST_FILTER", "")
    environment("BGOW_RUN_CONTEXT_MUTATION_MODE", "0")
    systemProperty("bgow.run-context.repository-root", repositoryInputRoot.absolutePath)
    systemProperty("user.home", "/work")
}

val runContextMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered release run-context mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.runcontext.RunContextTestKt")
    classpath = files(testClasses, mainClasses, dependencyClasspath)
    workingDir(rootProject.projectDir)
    environment("BGOW_RUN_CONTEXT_MUTATION_MODE", "1")
    systemProperty("bgow.run-context.repository-root", repositoryInputRoot.absolutePath)
    systemProperty("user.home", "/work")
}

val runContextCheck = tasks.named("check") {
    dependsOn(runContextTest)
}

rootProject.tasks.named("check") {
    dependsOn(runContextCheck)
}
