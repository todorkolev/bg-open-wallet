plugins {
    base
}

// The offline final-review tooling compiles against the build image's own
// kotlin-stdlib and declares no external coordinate, so neither
// `gradle/libs.versions.toml` nor `gradle/verification-metadata.xml` changes.
// Ed25519, SHA-256, DSSE PAE and RFC 8785 JCS are JDK-only.
//
// The compile classpath below is exactly the Kotlin runtime. This module has no
// project dependency at all: `:ops-keys`, `:ops-evidence` and every other
// component are absent from it, so "no runtime, no run scope and no OPS-KEYS
// use" is a property of the build graph rather than a rule a reviewer has to
// re-derive from the sources.
val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val bytecodeRuntime = files(fileTree(gradleLib) { include("asm-9.9.jar", "asm-tree-9.9.jar") })
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val testResourcesOutput = layout.buildDirectory.dir("resources/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val testResources = fileTree(moduleRoot.resolve("src/test/resources"))

val processTestResources by tasks.registering(Copy::class) {
    from(testResources)
    into(testResourcesOutput)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the offline final-review verification tooling"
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
            "-classpath", kotlinRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the final-review Kotlin tests"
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
            "-classpath", files(mainClasses, kotlinRuntime, bytecodeRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val finalReviewTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the offline final-review tests against the compiled implementation"
    dependsOn(compileTestKotlin, processTestResources)
    mainClass.set("bg.openwallet.integration.finalreview.FinalReviewTestKt")
    classpath = files(testClasses, testResourcesOutput, mainClasses, kotlinRuntime, bytecodeRuntime)
    workingDir(moduleRoot)
    systemProperty("java.locale.providers", "SPI,CLDR")
    environment("BGOW_FINAL_REVIEW_TEST_FILTER", "")
    environment("BGOW_FINAL_REVIEW_MUTATION_MODE", "0")
}

val finalReviewMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one explicitly filtered final-review mutation proof"
    dependsOn(compileTestKotlin, processTestResources)
    mainClass.set("bg.openwallet.integration.finalreview.FinalReviewTestKt")
    classpath = files(testClasses, testResourcesOutput, mainClasses, kotlinRuntime, bytecodeRuntime)
    workingDir(moduleRoot)
    systemProperty("java.locale.providers", "SPI,CLDR")
    environment("BGOW_FINAL_REVIEW_MUTATION_MODE", "1")
}

val finalReviewCheck = tasks.named("check") {
    dependsOn(finalReviewTest)
}

rootProject.tasks.named("check") {
    dependsOn(finalReviewCheck)
}
