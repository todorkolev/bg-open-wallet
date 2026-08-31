plugins {
    base
}

// This offline qualification module intentionally uses only the Kotlin runtime
// already present in the sealed build image. Android SDK and AGP coordinates
// cannot make a physical managed-device lane exist inside that image.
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
    description = "Compiles the offline Android qualification contracts"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", kotlinRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the offline Android qualification regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val androidQualificationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs offline Android input, producer-chain, and unresolved-state regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.androidqualification.AndroidQualificationTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
    workingDir(moduleRoot)
    environment(
        "BGOW_ANDROID_QUALIFICATION_TEST_FILTER",
        providers.environmentVariable("BGOW_ANDROID_QUALIFICATION_TEST_FILTER").orNull ?: "",
    )
}

val androidQualificationCheck = tasks.named("check") {
    dependsOn(androidQualificationTest)
}

rootProject.tasks.named("check") {
    dependsOn(androidQualificationCheck)
}
