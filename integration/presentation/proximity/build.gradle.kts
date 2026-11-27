plugins {
    base
}

val androidWallet = evaluationDependsOn(":app-and")
val verifier = evaluationDependsOn(":svc-verifier")
val pid = evaluationDependsOn(":svc-pid")
val status = evaluationDependsOn(":svc-status")
val trust = evaluationDependsOn(":svc-trust")
val walletProvider = evaluationDependsOn(":svc-wp")
val opsKeys = evaluationDependsOn(":ops-keys")
val rpAccessCa = evaluationDependsOn(":adp-rp-access-ca")

val androidMain = androidWallet.layout.buildDirectory.dir("classes/main")
val verifierMain = verifier.layout.buildDirectory.dir("classes/main")
val pidMain = pid.layout.buildDirectory.dir("classes/main")
val statusMain = status.layout.buildDirectory.dir("classes/main")
val statusResources = status.layout.buildDirectory.dir("resources/main")
val trustMain = trust.layout.buildDirectory.dir("classes/main")
val trustResources = trust.layout.buildDirectory.dir("resources/main")
val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val opsKeysMain = opsKeys.layout.buildDirectory.dir("classes/main")
val rpAccessCaMain = rpAccessCa.layout.buildDirectory.dir("classes/main")

val pidRuntime = pid.configurations.named("componentRuntime")
val pidDatabaseTestRuntime = pid.configurations.named("databaseTestRuntime")
val statusRuntime = status.configurations.named("componentRuntime")
val statusDatabaseTestRuntime = status.configurations.named("databaseTestRuntime")
val trustRuntime = trust.configurations.named("componentRuntime")
val walletProviderRuntime = walletProvider.configurations.named("componentRuntime")
val walletProviderDatabaseTestRuntime = walletProvider.configurations.named("databaseTestRuntime")
val rpAccessCaRuntime = rpAccessCa.configurations.named("componentRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val localMainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val trustStatusCacheSource = rootProject.file(
    "integration/presentation/trust-status/src/main/kotlin/bg/openwallet/integration/truststatus/AtomicTrustStatusCache.kt",
)
val mainSources = files(localMainSources, trustStatusCacheSource)
val localTestSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val trustStatusHarnessSource = rootProject.file(
    "integration/presentation/trust-status/src/test/kotlin/bg/openwallet/integration/truststatus/Harness.kt",
)
val serviceTestSupport = files(
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/EmbeddedPostgres.kt"),
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/TestSupport.kt"),
    rootProject.file("services/trust-publication/src/test/kotlin/bg/openwallet/trustpublication/TestSupport.kt"),
)
val testSources = files(localTestSources, trustStatusHarnessSource, serviceTestSupport)
val serviceClasspath = files(
    androidMain,
    verifierMain,
    // Borrowed status fixtures use internals from the friend output directory.
    statusMain, statusResources, statusRuntime, statusDatabaseTestRuntime,
    pidMain, pidRuntime, pidDatabaseTestRuntime,
    trustMain, trustResources, trustRuntime,
    walletProviderMain, walletProviderRuntime, walletProviderDatabaseTestRuntime,
    opsKeysMain,
    rpAccessCaMain, rpAccessCaRuntime,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    androidWallet.tasks.named("compileKotlin"),
    verifier.tasks.named("compileKotlin"),
    pid.tasks.named("compileKotlin"),
    status.tasks.named("compileKotlin"),
    status.tasks.named("processResources"),
    trust.tasks.named("compileKotlin"),
    trust.tasks.named("processResources"),
    walletProvider.tasks.named("compileKotlin"),
    opsKeys.tasks.named("compileKotlin"),
    rpAccessCa.tasks.named("compileKotlin"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the real QR/BLE proximity presentation integration"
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
    description = "Compiles proximity presentation integration and fault-injection regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        val friendPaths = listOf(
            androidMain, verifierMain, pidMain, statusMain, trustMain, walletProviderMain, opsKeysMain, rpAccessCaMain,
        ).joinToString(",") { it.get().asFile.absolutePath }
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

val proximityPresentationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the real RP-SYN-AGE-CHECK QR/BLE presentation integration"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.presentationproximity.ProximityPresentationE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.proximity-presentation.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath,
    )
    environment("BGOW_PROXIMITY_PRESENTATION_TEST_FILTER", "")
}

val proximityPresentationMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one filtered proximity presentation mutation proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.presentationproximity.ProximityPresentationE2eTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty(
        "bgow.proximity-presentation.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres-mutation").get().asFile.absolutePath,
    )
}

val proximityPresentationCheck = tasks.named("check") { dependsOn(proximityPresentationTest) }
rootProject.tasks.named("check") { dependsOn(proximityPresentationCheck) }
