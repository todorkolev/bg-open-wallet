plugins {
    base
}

// BGOW-001.130 registers :app-verifier-android as the Android verifier
// application module, beside the existing apps/verifier web application rather
// than in place of it. The verifier shell is BGOW-001.94, so both source sets
// are still empty: the compile tasks are registered and reached, and they have
// nothing to compile until that task adds it.
val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val applicationManifest = moduleRoot.resolve("src/main/AndroidManifest.xml")
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the Android verifier application module"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    onlyIf { !mainSources.isEmpty }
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
    description = "Compiles the Android verifier application module regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    onlyIf { !testSources.isEmpty }
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

// A registration without its own manifest is not a buildable Android module.
// This task decides that against real bytes on every run instead of leaving it
// for the task that adds the shell to discover.
val verifierApplicationRegistration by tasks.registering {
    group = "verification"
    description = "Checks that the Android verifier application module is buildable and empty"
    dependsOn(compileTestKotlin)
    inputs.file(applicationManifest)
    val mainSourceCount = mainSources.files.size
    val testSourceCount = testSources.files.size
    doLast {
        check(applicationManifest.isFile) {
            "APPLICATION_MANIFEST_ABSENT: ${applicationManifest.path}"
        }
        logger.lifecycle(
            "android_application_module=:app-verifier-android " +
                "main_sources=$mainSourceCount test_sources=$testSourceCount",
        )
    }
}

val verifierApplicationCheck = tasks.named("check") {
    dependsOn(verifierApplicationRegistration)
}

rootProject.tasks.named("check") {
    dependsOn(verifierApplicationCheck)
}
