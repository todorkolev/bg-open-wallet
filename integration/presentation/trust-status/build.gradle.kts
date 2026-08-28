plugins {
    base
}

val status = evaluationDependsOn(":svc-status")
val trust = evaluationDependsOn(":svc-trust")
val walletProvider = evaluationDependsOn(":svc-wp")
val opsKeys = evaluationDependsOn(":ops-keys")

val statusMain = status.layout.buildDirectory.dir("classes/main")
val statusResources = status.layout.buildDirectory.dir("resources/main")
val trustMain = trust.layout.buildDirectory.dir("classes/main")
val trustResources = trust.layout.buildDirectory.dir("resources/main")
val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val opsKeysMain = opsKeys.layout.buildDirectory.dir("classes/main")
val statusRuntime = status.configurations.named("componentRuntime")
val statusDatabaseTestRuntime = status.configurations.named("databaseTestRuntime")
val trustRuntime = trust.configurations.named("componentRuntime")
val walletProviderRuntime = walletProvider.configurations.named("componentRuntime")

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
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/TestSupport.kt"),
    rootProject.file("services/trust-publication/src/test/kotlin/bg/openwallet/trustpublication/TestSupport.kt"),
)
val testSources = files(localTestSources, serviceTestSupport)
val serviceClasspath = files(
    statusMain,
    statusResources,
    statusRuntime,
    statusDatabaseTestRuntime,
    trustMain,
    trustResources,
    trustRuntime,
    walletProviderMain,
    walletProviderRuntime,
    opsKeysMain,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    status.tasks.named("compileKotlin"),
    status.tasks.named("processResources"),
    trust.tasks.named("compileKotlin"),
    trust.tasks.named("processResources"),
    walletProvider.tasks.named("compileKotlin"),
    opsKeys.tasks.named("compileKotlin"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the real trust/status/time integration cache"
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
    description = "Compiles trust/status lifecycle and shutdown regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        val friendPaths = listOf(statusMain, trustMain, walletProviderMain)
            .joinToString(",") { it.get().asFile.absolutePath }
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

val trustStatusTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the real trust, time, status and terminal-lifecycle integration"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.truststatus.TrustStatusE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.trust-status.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath,
    )
    environment("BGOW_TRUST_STATUS_TEST_FILTER", "")
}

val trustStatusMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered trust/status mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.truststatus.TrustStatusE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.trust-status.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres-mutation").get().asFile.absolutePath,
    )
}

val trustStatusCheck = tasks.named("check") { dependsOn(trustStatusTest) }
rootProject.tasks.named("check") { dependsOn(trustStatusCheck) }
