plugins {
    base
}

val walletProvider = evaluationDependsOn(":svc-wp")
val pidProvider = evaluationDependsOn(":svc-pid")
val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val pidProviderMain = pidProvider.layout.buildDirectory.dir("classes/main")
val pidProviderResources = pidProvider.layout.buildDirectory.dir("resources/main")
val walletProviderRuntime = walletProvider.configurations.named("componentRuntime")
val pidProviderRuntime = pidProvider.configurations.named("componentRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val serviceClasspath = files(
    walletProviderMain,
    pidProviderMain,
    pidProviderResources,
    walletProviderRuntime,
    pidProviderRuntime,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    walletProvider.tasks.named("compileKotlin"),
    pidProvider.tasks.named("compileKotlin"),
    pidProvider.tasks.named("processResources"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the real-service onboarding composition"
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
    description = "Compiles onboarding end-to-end regressions"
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
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val onboardingTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs wallet activation and PID onboarding against the real public services"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.onboarding.OnboardingTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(moduleRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    environment("BGOW_ONBOARDING_TEST_FILTER", "")
}

val onboardingMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered onboarding mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.onboarding.OnboardingTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(moduleRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

val onboardingCheck = tasks.named("check") { dependsOn(onboardingTest) }
rootProject.tasks.named("check") { dependsOn(onboardingCheck) }
