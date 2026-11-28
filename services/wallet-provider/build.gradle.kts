plugins {
    base
}

val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val portalProxySource = "packages/policy-model/src/jvm/bg/openwallet/portal/PortalProxy.kt"
val sharedPortalProxy = rootProject.file(portalProxySource).takeIf { it.isFile }
    ?: file("/workspace/$portalProxySource")
val mainSources = files(
    fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") },
    sharedPortalProxy,
)
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val componentRuntime by configurations.creating
val databaseTestRuntime by configurations.creating

dependencies {
    componentRuntime(libs.ktor.server.core)
    componentRuntime(libs.ktor.server.cio)
    componentRuntime(libs.postgresql.jdbc)
    databaseTestRuntime(libs.embedded.postgres.binaries.linux.amd64)
    databaseTestRuntime(libs.flyway.core)
    databaseTestRuntime(libs.flyway.postgresql)
    databaseTestRuntime(libs.xz)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the Ktor Wallet Provider with the pinned build-image compiler"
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
            "-classpath", componentRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles Wallet Provider regression and condition-verification tests"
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
            "-classpath", files(mainClasses, componentRuntime, databaseTestRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val walletProviderTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs compiled Wallet Provider security and contract regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.walletprovider.WalletProviderTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    workingDir(componentRoot)
    // The production entrypoint proof launches a separate JVM on main classes only; test classes
    // are deliberately absent from this classpath so no test double can reach that process.
    systemProperty("bgow.wallet-provider.main-classpath", files(mainClasses, componentRuntime).asPath)
    systemProperty(
        "bgow.wallet-provider.test-scratch",
        layout.buildDirectory.dir("production-entrypoint").get().asFile.absolutePath,
    )
    providers.gradleProperty("walletProviderTestName").orNull?.let { args(it) }
}

val walletProviderDatabaseReadinessHttpProbe by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the host-orchestrated Wallet Provider database readiness HTTP proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.walletprovider.DatabaseReadinessHttpProbeKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    providers.gradleProperty("walletProviderDatabaseReadinessArgs").orNull?.let { args(it.split('|')) }
}

val walletProviderLifecycleProcessProbe by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs one phase of the cross-process PostgreSQL lifecycle durability proof"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.walletprovider.LifecycleProcessProbeKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    providers.gradleProperty("walletProviderLifecycleProcessArgs").orNull?.let { args(it.split('|')) }
}

val walletProviderPostgresTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs enforced PostgreSQL atomicity and cross-process Wallet Provider proofs"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.walletprovider.WalletProviderPostgresTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime, databaseTestRuntime)
    workingDir(componentRoot)
    systemProperty(
        "bgow.wallet-provider.postgres-scratch",
        layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath,
    )
}

val walletProviderCheck = tasks.named("check") {
    dependsOn(walletProviderTest, walletProviderPostgresTest)
}

rootProject.tasks.named("check") {
    dependsOn(walletProviderCheck)
}

tasks.register("writePortalFixtureClasspath") {
    dependsOn(compileTestKotlin)
    val runtime = files(testClasses, mainClasses, componentRuntime)
    val destination = layout.buildDirectory.file("portal-fixture-classpath.txt")
    inputs.files(runtime)
    outputs.file(destination)
    doLast { destination.get().asFile.writeText(runtime.asPath + "\n") }
}
