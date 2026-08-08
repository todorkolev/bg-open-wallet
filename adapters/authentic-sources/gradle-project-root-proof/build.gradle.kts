plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(projectDir.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(projectDir.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the second-module writable-project-root proof"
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
    description = "Compiles the second-module writable-project-root test"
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
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val writableProjectRootTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the second-module test from its distinct writable project directory"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.build.WritableProjectRootProofTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
}

val projectCheck = tasks.named("check") {
    dependsOn(writableProjectRootTest)
}

rootProject.tasks.named("check") {
    dependsOn(projectCheck)
}
