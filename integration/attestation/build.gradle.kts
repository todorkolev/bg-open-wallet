plugins {
    base
}

val walletProvider = evaluationDependsOn(":svc-wp")
val pidProvider = evaluationDependsOn(":svc-pid")
val attestationProvider = evaluationDependsOn(":svc-attest")
val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val pidProviderMain = pidProvider.layout.buildDirectory.dir("classes/main")
val pidProviderResources = pidProvider.layout.buildDirectory.dir("resources/main")
val attestationProviderMain = attestationProvider.layout.buildDirectory.dir("classes/main")
val attestationProviderResources = attestationProvider.layout.buildDirectory.dir("resources/main")
val walletProviderRuntime = walletProvider.configurations.named("componentRuntime")
val pidProviderRuntime = pidProvider.configurations.named("componentRuntime")
val attestationProviderRuntime = attestationProvider.configurations.named("componentRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val localTestSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val onboardingSupport = files(
    rootProject.file("integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/Canon.kt"),
    rootProject.file("integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/Support.kt"),
    rootProject.file("integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/PidFlow.kt"),
)
val testSources = files(localTestSources, onboardingSupport)
val serviceClasspath = files(
    walletProviderMain,
    pidProviderMain,
    pidProviderResources,
    attestationProviderMain,
    attestationProviderResources,
    walletProviderRuntime,
    pidProviderRuntime,
    attestationProviderRuntime,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    walletProvider.tasks.named("compileKotlin"),
    pidProvider.tasks.named("compileKotlin"),
    pidProvider.tasks.named("processResources"),
    attestationProvider.tasks.named("compileKotlin"),
    attestationProvider.tasks.named("processResources"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the digest-bound attestation composition"
    dependsOn(serviceCompiles)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", serviceClasspath.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles Proof-of-Age issuance and replenishment regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, serviceClasspath).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${attestationProviderMain.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val attestTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs Proof-of-Age issuance and replenishment through real WP, PID and attestation services"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.attestation.AttestationE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(moduleRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    environment("BGOW_ATTEST_TEST_FILTER", "")
}

val attestMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered attestation mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.attestation.AttestationE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(moduleRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

val attestCheck = tasks.named("check") { dependsOn(attestTest) }
rootProject.tasks.named("check") { dependsOn(attestCheck) }
