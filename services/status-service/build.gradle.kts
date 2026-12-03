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
val opsKeysClasses = project(":ops-keys").layout.buildDirectory.dir("classes/main")
val repositoryRoot = file("/workspace").takeIf { it.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml").isFile }
    ?: rootProject.projectDir
val canonicalProfile = repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")

val componentRuntime by configurations.creating
val databaseTestRuntime by configurations.creating

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.spring.boot.starter.webflux)
    componentRuntime(libs.spring.boot.starter.data.r2dbc)
    componentRuntime(libs.r2dbc.postgresql)
    componentRuntime(libs.postgresql.jdbc)
    componentRuntime(libs.flyway.core)
    componentRuntime(libs.flyway.postgresql)
    componentRuntime(libs.json.canonicalization)
    componentRuntime(libs.bouncycastle.pkix)
    componentRuntime(libs.cose.java)
    databaseTestRuntime(libs.embedded.postgres.binaries.linux.amd64)
    databaseTestRuntime(libs.xz)
}

val processResources by tasks.registering(Sync::class) {
    from(componentRoot.resolve("src/main/resources"))
    from(canonicalProfile) { into("canonical") }
    into(mainResources)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the privacy-preserving status publisher"
    dependsOn(":ops-keys:compileKotlin")
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(componentRuntime, opsKeysClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val attestationCounterpartClasses = files(project(":svc-attest").layout.buildDirectory.dir("classes/main"))
    .builtBy(":svc-attest:compileKotlin")
val attestationHttpFixtures = files(
    project(":svc-attest").layout.buildDirectory.dir("classes/test"),
    project(":svc-attest").layout.buildDirectory.dir("resources/main"),
).builtBy(":svc-attest:compileTestKotlin", ":svc-attest:processResources")

val opsKeysTestFixtures = files(
    project(":ops-keys").layout.buildDirectory.dir("classes/test"),
    project(":ops-keys").layout.buildDirectory.dir("classes/raw-java"),
).builtBy(":ops-keys:compileTestKotlin")

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles status publication and PostgreSQL regressions"
    dependsOn(compileKotlin, attestationCounterpartClasses, attestationHttpFixtures, opsKeysTestFixtures)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, attestationCounterpartClasses, attestationHttpFixtures, opsKeysTestFixtures)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, componentRuntime, databaseTestRuntime, opsKeysClasses, attestationCounterpartClasses, attestationHttpFixtures, opsKeysTestFixtures).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath},${attestationCounterpartClasses.asPath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val statusServiceTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs signed status, lifecycle, tombstone, CRL and TLS regressions"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.statusservice.StatusServiceTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, opsKeysClasses)
    workingDir(repositoryRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Dio.netty.native.workdir=/work/netty")
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
    systemProperty("bgow.status-service.main-classpath", files(mainClasses, mainResources, componentRuntime, opsKeysClasses).asPath)
    providers.gradleProperty("statusServiceTestName").orNull?.let { args("--test", it) }
}

val statusServicePostgresTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs PostgreSQL allocation, association, cascade and outbox atomicity proofs"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.statusservice.StatusServicePostgresTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, databaseTestRuntime, opsKeysClasses, attestationCounterpartClasses, attestationHttpFixtures, opsKeysTestFixtures)
    workingDir(repositoryRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED", "--add-modules=jdk.crypto.cryptoki",
        "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED")
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
    systemProperty("bgow.status-service.postgres-scratch", layout.buildDirectory.dir("embedded-postgres").get().asFile.absolutePath)
    systemProperty("bgow.status-service.main-classpath", files(mainClasses, mainResources, componentRuntime, opsKeysClasses).asPath)
}

tasks.register<JavaExec>("bootRun") {
    group = "application"
    dependsOn(compileKotlin, processResources)
    mainClass.set("bg.openwallet.statusservice.MainKt")
    classpath = files(mainClasses, mainResources, componentRuntime, opsKeysClasses)
}

val statusServiceCheck = tasks.named("check") { dependsOn(statusServiceTest, statusServicePostgresTest) }
rootProject.tasks.named("check") { dependsOn(statusServiceCheck) }

val membershipStatusTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.statusservice.MembershipStatusTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, opsKeysClasses)
}
tasks.named("check") { dependsOn(membershipStatusTest) }

val membershipStatusRuntime by configurations.creating {
    extendsFrom(componentRuntime)
    isCanBeConsumed = true
    isCanBeResolved = false
}
val membershipStatusJar by tasks.registering(Jar::class) {
    dependsOn(compileKotlin)
    from(mainClasses)
}
val opsKeysClient = files(project(":ops-keys").layout.buildDirectory.file("libs/ops-keys-client.jar"))
    .builtBy(":ops-keys:clientJar")
dependencies.add(membershipStatusRuntime.name, opsKeysClient)
artifacts.add(membershipStatusRuntime.name, membershipStatusJar)
