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
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the portable Android wallet domain core with the pinned build-image compiler"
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
    description = "Compiles the Android wallet domain regression suite"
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
            "-classpath", files(mainClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

// The Android application module :app-and-app (BGOW-001.130) consumes the
// compiled wallet core through this configuration. The core keeps its existing
// root and its domain regressions; nothing moves and nothing is duplicated.
val walletCoreClasses by configurations.creating {
    isCanBeConsumed = true
    isCanBeResolved = false
}

artifacts {
    add(walletCoreClasses.name, mainClasses) {
        builtBy(compileKotlin)
    }
}

val androidWalletTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs tests directly against the portable Android wallet domain core"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.androidwallet.AndroidWalletTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
    workingDir(moduleRoot)
    environment("BGOW_TEST_FILTER", providers.environmentVariable("BGOW_TEST_FILTER").orNull ?: "")
}

val androidWalletCheck = tasks.named("check") {
    dependsOn(androidWalletTest)
}

// When this build is the root project, `check` already is androidWalletCheck; wiring it to itself would cycle.
if (project != rootProject) {
    rootProject.tasks.named("check") {
        dependsOn(androidWalletCheck)
    }
}
