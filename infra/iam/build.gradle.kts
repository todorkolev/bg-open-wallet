plugins {
    base
}

// OPS-IAM is an offline, dependency-free verifier. The sealed image's Kotlin
// compiler/runtime and JDK supply all compilation, RFC 6962 hashing, and
// signature primitives; no external coordinate or lock-file change is needed.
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
    description = "Compiles the offline CTR-035 governance implementation"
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
    description = "Compiles the OPS-IAM governance and unresolved-state regressions"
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

val opsIamTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs CTR-035, RFC 6962/C2SP, settlement, and unresolved-state regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.infra.iam.OpsIamTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
    workingDir(moduleRoot)
    doFirst {
        val processHome = sequenceOf(file("/work"), file(System.getenv("HOME") ?: ""))
            .firstOrNull { it.isDirectory && it.canWrite() }
            ?: error("OPS-IAM requires a writable HOME for bounded test scratch")
        environment(
            "HOME" to processHome.absolutePath,
            "BGOW_OPS_IAM_TEST_FILTER" to
                (providers.environmentVariable("BGOW_OPS_IAM_TEST_FILTER").orNull ?: ""),
        )
        jvmArgs("-Duser.home=${processHome.absolutePath}")
    }
}

val opsIamCheck = tasks.named("check") {
    dependsOn(opsIamTest)
}

rootProject.tasks.named("check") {
    dependsOn(opsIamCheck)
}
