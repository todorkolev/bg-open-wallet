plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val componentRuntime by configurations.creating

dependencies {
    componentRuntime(libs.bouncycastle.pkix)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-QTSP CSC API v2.0 Kotlin client"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, componentRuntime)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(kotlinRuntime, componentRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-QTSP CSC API v2.0 unit tests"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, componentRuntime)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, kotlinRuntime, componentRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val qtspTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs real loopback TLS 1.3 CSC API v2.0 QTSP client tests"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.qtsp.CscV2QtspClientTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime, componentRuntime)
    workingDir(componentRoot)
}

val qtspCheck = tasks.named("check") {
    dependsOn(qtspTest)
}

rootProject.tasks.named("check") {
    dependsOn(qtspCheck)
}
