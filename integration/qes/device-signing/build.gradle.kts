plugins {
    base
}

val androidWallet = evaluationDependsOn(":app-and")
val validation = evaluationDependsOn(":svc-val")
val status = evaluationDependsOn(":svc-status")
val trust = evaluationDependsOn(":svc-trust")

val opsKeysMain = project(":ops-keys").layout.buildDirectory.dir("classes/main")
val androidMain = androidWallet.layout.buildDirectory.dir("classes/main")
val validationMain = validation.layout.buildDirectory.dir("classes/main")
val trustMain = trust.layout.buildDirectory.dir("classes/main")
val statusMain = status.layout.buildDirectory.dir("classes/main")
val statusResources = status.layout.buildDirectory.dir("resources/main")
val validationRuntime = validation.configurations.named("componentRuntime")
val statusRuntime = status.configurations.named("componentRuntime")
val statusDatabaseTestRuntime = status.configurations.named("databaseTestRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val localTestSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val serviceTestSupport = files(
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/EmbeddedPostgres.kt"),
)
val testSources = files(localTestSources, serviceTestSupport)
val serviceClasspath = files(
    androidMain, opsKeysMain, trustMain,
    validationMain, validationRuntime,
    statusMain, statusResources, statusRuntime, statusDatabaseTestRuntime,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    androidWallet.tasks.named("compileKotlin"),
    ":ops-keys:compileKotlin",
    validation.tasks.named("compileKotlin"),
    status.tasks.named("compileKotlin"),
    trust.tasks.named("compileKotlin"),
    status.tasks.named("processResources"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the synthetic device-held PAdES integration"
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
    description = "Compiles device-signing E2E and fault-injection regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        val friendPaths = listOf(
            mainClasses.get().asFile.absolutePath,
            androidMain.get().asFile.absolutePath,
            validationMain.get().asFile.absolutePath,
            statusMain.get().asFile.absolutePath,
        ).joinToString(",")
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, serviceClasspath).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=$friendPaths",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val deviceSigningTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs both-wallet PAdES signing, validation, rotation and WYSIWYS integration"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.devicesigning.DeviceSigningE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.device-signing.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath,
    )
    environment("BGOW_DEVICE_SIGNING_TEST_FILTER", "")
}

val deviceSigningMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered device-signing mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.devicesigning.DeviceSigningE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.device-signing.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres-mutation").get().asFile.absolutePath,
    )
}

val deviceSigningCheck = tasks.named("check") { dependsOn(deviceSigningTest, deviceSigningMutationTest) }
rootProject.tasks.named("check") { dependsOn(deviceSigningCheck) }
