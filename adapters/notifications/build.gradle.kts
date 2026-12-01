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
    description = "Compiles the privacy-preserving notifications adapter"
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
            "-classpath", files(kotlinRuntime, componentRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the privacy-preserving notifications adapter tests"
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
            "-classpath", files(mainClasses, kotlinRuntime, componentRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val notificationsTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs FCM v1, APNs HTTP/2, signed webhook, and zero-PII notification tests"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.notifications.NotificationAdapterTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime, componentRuntime)
    workingDir(componentRoot)
}

val notificationsCheck = tasks.named("check") {
    dependsOn(notificationsTest)
}

rootProject.tasks.named("check") {
    dependsOn(notificationsCheck)
}
