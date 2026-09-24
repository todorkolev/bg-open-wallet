plugins {
    base
}

// BGOW-001.130 registers :app-and-app as the Android application module at
// apps/android-wallet/app. The wallet core library stays where it is, at
// :app-and, and is consumed through its `walletCoreClasses` configuration
// rather than moved or duplicated here. The application shell itself remains
// BGOW-001.90, so both source sets are still empty: the compile tasks are
// registered and reached, and they have nothing to compile until that task
// adds it.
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

val walletCore by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

dependencies {
    walletCore(project(path = ":app-and", configuration = "walletCoreClasses"))
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the Android wallet application module against the wallet core"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    inputs.files(walletCore)
    outputs.dir(mainClasses)
    onlyIf { !mainSources.isEmpty }
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(walletCore, kotlinRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the Android wallet application module regressions"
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
            "-classpath", files(mainClasses, walletCore, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

// A registration whose descriptor, manifest or consumed core is missing is not
// a buildable module. This task decides that against real bytes on every run
// instead of leaving it for the task that adds the shell to discover.
val androidApplicationRegistration by tasks.registering {
    group = "verification"
    description = "Checks that the Android wallet application module is buildable and empty"
    dependsOn(compileTestKotlin)
    inputs.file(applicationManifest)
    inputs.files(walletCore)
    val resolvedWalletCore = walletCore
    val mainSourceCount = mainSources.files.size
    val testSourceCount = testSources.files.size
    doLast {
        check(applicationManifest.isFile) {
            "APPLICATION_MANIFEST_ABSENT: ${applicationManifest.path}"
        }
        check(resolvedWalletCore.files.isNotEmpty()) { "WALLET_CORE_NOT_CONSUMED: :app-and" }
        logger.lifecycle(
            "android_application_module=:app-and-app wallet_core=${resolvedWalletCore.files.size} " +
                "main_sources=$mainSourceCount test_sources=$testSourceCount",
        )
    }
}

val androidApplicationCheck = tasks.named("check") {
    dependsOn(androidApplicationRegistration)
}

rootProject.tasks.named("check") {
    dependsOn(androidApplicationCheck)
}
