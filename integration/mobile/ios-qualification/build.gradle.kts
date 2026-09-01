plugins {
    base
}

// This boundary uses only the Kotlin and Swift runtimes already sealed in the
// build image. It deliberately declares no external coordinate and does not
// create Package.resolved: the iOS Swift package has no dependencies.
val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val opsEvidence = evaluationDependsOn(":ops-evidence")
val opsKeys = evaluationDependsOn(":ops-keys")
val opsEvidenceClasses = opsEvidence.layout.buildDirectory.dir("classes/main")
val opsKeysClasses = opsKeys.layout.buildDirectory.dir("classes/main")
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles offline iOS qualification validators"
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
    description = "Compiles offline iOS qualification regressions"
    dependsOn(compileKotlin, opsEvidence.tasks.named("compileKotlin"), opsKeys.tasks.named("compileKotlin"))
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, opsEvidenceClasses, opsKeysClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val swiftCoreTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Builds and tests the Linux-portable iOS core with SwiftPM"
    workingDir(rootProject.projectDir)
    commandLine(
        "swift", "test", "--package-path", "apps/ios-wallet",
        "--scratch-path", "/work/swift-build/ios-qualification", "--jobs", "2",
    )
    environment("HOME", "/work/swift-home")
    environment("TMPDIR", "/work/swift-tmp")
    inputs.files(fileTree(rootProject.file("apps/ios-wallet")) {
        include("Package.swift", "Sources/**/*.swift", "Tests/**/*.swift")
        exclude("Package.resolved")
    })
    doFirst {
        file("/work/swift-home").mkdirs()
        file("/work/swift-build/ios-qualification").mkdirs()
        file("/work/swift-tmp").mkdirs()
        check(!rootProject.file("apps/ios-wallet/Package.resolved").exists()) {
            "Package.resolved is prohibited for the dependency-free iOS package"
        }
    }
}

val iosQualificationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs iOS archive, Apple evidence, MobSF and unresolved-state regressions"
    dependsOn(compileTestKotlin, swiftCoreTest)
    mainClass.set("bg.openwallet.integration.iosqualification.IosQualificationTestKt")
    classpath = files(testClasses, mainClasses, opsEvidenceClasses, opsKeysClasses, kotlinRuntime)
    workingDir(moduleRoot)
    environment(
        "BGOW_IOS_QUALIFICATION_TEST_FILTER",
        providers.environmentVariable("BGOW_IOS_QUALIFICATION_TEST_FILTER").orNull ?: "",
    )
}

val iosQualificationCheck = tasks.named("check") {
    dependsOn(iosQualificationTest)
}

rootProject.tasks.named("check") {
    dependsOn(iosQualificationCheck)
}
