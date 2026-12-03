plugins {
    base
}

val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainResources = layout.buildDirectory.dir("resources/main")
val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val canonicalProfile = rootProject.file("baseline/test-profiles/onboarding-synthetic-v1.yaml").let { local ->
    if (local.isFile) local else file("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")
}

val componentRuntime by configurations.creating
val databaseTestRuntime by configurations.creating
val walletProvider = evaluationDependsOn(":svc-wp")
val walletProviderMain = walletProvider.layout.buildDirectory.dir("classes/main")
val walletProviderTestClasspath = files(walletProviderMain, walletProvider.configurations.named("componentRuntime"))
    .builtBy(walletProvider.tasks.named("compileKotlin"))
val matchingClasses = files(project(":adp-match").layout.buildDirectory.dir("classes/main"))
    .builtBy(":adp-match:compileKotlin")
// BGOW_PID_IDENTITY_MODE=EAUTH_REGIX composes the real eAuth 2.0 and RegiX adapters (class directories only,
// plus the catalogue runtime ADP-REG is compiled against); no new external coordinates are introduced.
val identityProofingClasses = files(project(":adp-idproof").layout.buildDirectory.dir("classes/main"))
    .builtBy(":adp-idproof:compileKotlin")
val authenticSourceClasses = files(project(":adp-reg").layout.buildDirectory.dir("classes/main"))
    .builtBy(":adp-reg:compileKotlin")

val processResources by tasks.registering(Sync::class) {
    from(componentRoot.resolve("src/main/resources"))
    from(canonicalProfile) {
        into("canonical")
    }
    into(mainResources)
}

dependencies {
    componentRuntime(matchingClasses)
    componentRuntime(identityProofingClasses)
    componentRuntime(authenticSourceClasses)
    componentRuntime(project(path = ":svc-catalog", configuration = "catalogueRuntime"))
    componentRuntime(project(path = ":svc-status", configuration = "membershipStatusRuntime"))
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.spring.boot.starter.webflux)
    componentRuntime(libs.spring.boot.starter.data.r2dbc)
    componentRuntime(libs.r2dbc.postgresql)
    componentRuntime(libs.postgresql.jdbc)
    componentRuntime(libs.flyway.core)
    componentRuntime(libs.flyway.postgresql)
    componentRuntime(libs.cose.java)
    componentRuntime(libs.json.canonicalization)
    componentRuntime(libs.bouncycastle.pkix)
    databaseTestRuntime(libs.embedded.postgres.binaries.linux.amd64)
    databaseTestRuntime(libs.xz)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, componentRuntime)
    outputs.dir(mainClasses)
    doFirst {
        args("-Werror", "-java-parameters", "-no-stdlib", "-no-reflect", "-classpath", componentRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray())
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, walletProviderTestClasspath)
    outputs.dir(testClasses)
    doFirst {
        args("-Werror", "-java-parameters", "-no-stdlib", "-no-reflect", "-classpath", files(mainClasses, componentRuntime, databaseTestRuntime, walletProviderTestClasspath).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath},${walletProviderMain.get().asFile.absolutePath}",
            "-jvm-target", "25", *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray())
    }
}

val pidProviderTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.pidprovider.PidProviderTestKt")
    dependsOn(processResources)
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, databaseTestRuntime, walletProviderTestClasspath)
    workingDir(rootProject.projectDir)
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Dio.netty.native.workdir=/work/netty")
    // The production composition probe launches the deployed entrypoint in a separate JVM on
    // exactly the bootRun classpath below; test classes are deliberately absent from it so no test
    // double can reach the composition under observation.
    systemProperty("bgow.pid-provider.main-classpath", files(mainClasses, mainResources, componentRuntime).asPath)
    systemProperty(
        "bgow.pid-provider.test-scratch",
        layout.buildDirectory.dir("production-composition").get().asFile.absolutePath,
    )
    providers.gradleProperty("pidProviderTestName").orNull?.let { args(it) }
}

tasks.register<JavaExec>("bootRun") {
    group = "application"
    description = "Runs the Spring WebFlux PID Provider"
    dependsOn(compileKotlin, processResources)
    mainClass.set("bg.openwallet.pidprovider.MainKt")
    classpath = files(mainClasses, mainResources, componentRuntime)
}

val pidProviderCheck = tasks.named("check") { dependsOn(pidProviderTest) }
rootProject.tasks.named("check") { dependsOn(pidProviderCheck) }
