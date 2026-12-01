plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val adapterRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(adapterRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(adapterRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-IDPROOF Kotlin implementation with the pinned build-image compiler"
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

val testCryptoRuntime by configurations.creating

dependencies {
    testCryptoRuntime(libs.bouncycastle.pkix)
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-IDPROOF Kotlin unit tests"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, testCryptoRuntime)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, kotlinRuntime, testCryptoRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val adapterTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs tests directly against the compiled ADP-IDPROOF Kotlin implementation"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.identityproofing.SyntheticIdentityProofingAdapterTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime)
    workingDir(adapterRoot)
}

val eAuth2Test by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs Bulgarian eAuth 2.0 SAML 2.0 LoA High adapter tests"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.identityproofing.EAuth2IdentityProofingAdapterTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime, testCryptoRuntime)
    workingDir(adapterRoot)
}

val conditionTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Checks the pinned 111-condition deferral ledger and owner mutation proofs"
    commandLine("python3", "-B", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_conditions.py")
    workingDir(adapterRoot)
}

val adpIdproofCheck = tasks.named("check") {
    dependsOn(adapterTest, eAuth2Test, conditionTest)
}

rootProject.tasks.named("check") {
    dependsOn(adpIdproofCheck)
}
