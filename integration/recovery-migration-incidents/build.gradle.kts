plugins {
    base
}

val walletProvider = evaluationDependsOn(":svc-wp")
val attestation = evaluationDependsOn(":svc-attest")
val status = evaluationDependsOn(":svc-status")
val pid = evaluationDependsOn(":svc-pid")
val rpRegistry = evaluationDependsOn(":svc-rpreg")
val androidWallet = evaluationDependsOn(":app-and")
val support = evaluationDependsOn(":adp-support")
val incident = evaluationDependsOn(":svc-incident")
val incidentNotification = evaluationDependsOn(":adp-incident-notif")

val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val attestationMain = attestation.layout.buildDirectory.dir("classes/main")
val statusMain = status.layout.buildDirectory.dir("classes/main")
val statusResources = status.layout.buildDirectory.dir("resources/main")
val pidMain = pid.layout.buildDirectory.dir("classes/main")
val rpRegistryMain = rpRegistry.layout.buildDirectory.dir("classes/main")
val rpRegistryResources = rpRegistry.layout.buildDirectory.dir("resources/main")
val androidMain = androidWallet.layout.buildDirectory.dir("classes/main")
val supportMain = support.layout.buildDirectory.dir("classes/main")
val incidentMain = incident.layout.buildDirectory.dir("classes/main")
val incidentNotificationMain = incidentNotification.layout.buildDirectory.dir("classes/main")
val accessCaMain = rootProject.file("adapters/rp-access-ca/build/classes/main")
val opsKeysMain = rootProject.file("infra/key-management/build/classes/main")

val walletProviderRuntime = walletProvider.configurations.named("componentRuntime")
val walletProviderDatabaseRuntime = walletProvider.configurations.named("databaseTestRuntime")
val attestationRuntime = attestation.configurations.named("componentRuntime")
val statusRuntime = status.configurations.named("componentRuntime")
val statusDatabaseRuntime = status.configurations.named("databaseTestRuntime")
val pidRuntime = pid.configurations.named("componentRuntime")
val rpRegistryRuntime = rpRegistry.configurations.named("componentRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val repositoryInputRoot = File("/workspace").takeIf { it.resolve("settings.gradle.kts").isFile } ?: rootProject.projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val localTestSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val borrowedTestSupport = files(
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/EmbeddedPostgres.kt"),
    rootProject.file("services/status-service/src/test/kotlin/bg/openwallet/statusservice/TestSupport.kt"),
    rootProject.file("services/rp-registry/src/test/kotlin/bg/openwallet/rpreg/TestSupport.kt"),
    rootProject.file("services/wallet-provider/src/test/kotlin/bg/openwallet/walletprovider/TestSigning.kt"),
    rootProject.file("services/wallet-provider/src/test/kotlin/bg/openwallet/walletprovider/LifecycleTest.kt"),
)
val testSources = files(localTestSources, borrowedTestSupport)

val serviceClasspath = files(
    walletProviderMain, walletProviderRuntime, walletProviderDatabaseRuntime,
    // The borrowed status tests use internal declarations. Keep the friend
    // output ahead of the status publication JAR in the attestation runtime.
    statusMain, statusResources, statusRuntime, statusDatabaseRuntime,
    attestationMain, attestationRuntime,
    pidMain, pidRuntime,
    rpRegistryMain, rpRegistryResources, rpRegistryRuntime, accessCaMain, opsKeysMain,
    androidMain, supportMain, incidentMain, incidentNotificationMain,
    kotlinRuntime,
)

val serviceCompiles = listOf(
    walletProvider.tasks.named("compileKotlin"),
    attestation.tasks.named("compileKotlin"),
    status.tasks.named("compileKotlin"),
    status.tasks.named("processResources"),
    pid.tasks.named("compileKotlin"),
    rpRegistry.tasks.named("compileKotlin"),
    rpRegistry.tasks.named("processResources"),
    androidWallet.tasks.named("compileKotlin"),
    support.tasks.named("compileKotlin"),
    incident.tasks.named("compileKotlin"),
    incidentNotification.tasks.named("compileKotlin"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the lost-unit, rights, notice and incident integration"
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
    description = "Compiles recovery, migration-absence, rights, notice and incident regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        val friendPaths = listOf(
            mainClasses.get().asFile.absolutePath,
            walletProviderMain.get().asFile.absolutePath,
            androidMain.get().asFile.absolutePath,
            rpRegistryMain.get().asFile.absolutePath,
            supportMain.get().asFile.absolutePath,
            incidentMain.get().asFile.absolutePath,
            incidentNotificationMain.get().asFile.absolutePath,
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

val recoveryMigrationIncidentsTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the eight-AC recovery, rights, notice and incident integration"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.recoverymigrationincidents.RecoveryMigrationIncidentsTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    environment("BGOW_RECOVERY_MIGRATION_INCIDENTS_TEST_FILTER", "")
    systemProperty("bgow.repository.root", repositoryInputRoot.absolutePath)
    systemProperty("bgow.recovery-migration-incidents.repository-root", repositoryInputRoot.absolutePath)
    System.getProperty("bgow.recovery-migration-incidents.test-filter")?.let {
        systemProperty("bgow.recovery-migration-incidents.test-filter", it)
    }
    systemProperty(
        "bgow.recovery-migration-incidents.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath,
    )
}

val recoveryMigrationIncidentsMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Attacks every recovery, rights, notice and incident guard"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.recoverymigrationincidents.RecoveryMigrationIncidentsTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    environment("BGOW_RECOVERY_MIGRATION_INCIDENTS_TEST_FILTER", "mutation-load-bearing")
    systemProperty("bgow.repository.root", repositoryInputRoot.absolutePath)
    systemProperty("bgow.recovery-migration-incidents.repository-root", repositoryInputRoot.absolutePath)
}

val recoveryMigrationIncidentsCheck = tasks.named("check") {
    dependsOn(recoveryMigrationIncidentsTest, recoveryMigrationIncidentsMutationTest)
}

rootProject.tasks.named("check") {
    dependsOn(recoveryMigrationIncidentsCheck)
}
