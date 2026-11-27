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

val notificationClasses = project(":adp-incident-notif").layout.buildDirectory.dir("classes/main")

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the synthetic incident orchestration service"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    dependsOn(":adp-incident-notif:compileKotlin")
    inputs.files(mainSources, notificationClasses)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(kotlinRuntime, notificationClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles incident orchestration contract regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, mainClasses, notificationClasses)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, notificationClasses, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val incidentOrchestrationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs synthetic incident orchestration regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.incidentorchestration.IncidentOrchestrationTestKt")
    classpath = files(testClasses, mainClasses, notificationClasses, kotlinRuntime)
    workingDir(componentRoot)
    providers.gradleProperty("incidentOrchestrationTestName").orNull?.let { args("--test", it) }
}

val incidentOrchestrationCheck = tasks.named("check") {
    dependsOn(incidentOrchestrationTest)
}

rootProject.tasks.named("check") {
    dependsOn(incidentOrchestrationCheck)
}
