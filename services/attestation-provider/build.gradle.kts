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
val opsKeysClasses = project(":ops-keys").layout.buildDirectory.dir("classes/main")

val processResources by tasks.registering(Sync::class) {
    from(canonicalProfile) { into("canonical") }
    into(mainResources)
}

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(files(opsKeysClasses).builtBy(":ops-keys:compileKotlin"))
    componentRuntime(project(path = ":svc-catalog", configuration = "catalogueRuntime"))
    componentRuntime(project(path = ":svc-status", configuration = "membershipStatusRuntime"))
    componentRuntime(libs.spring.boot.starter.webflux)
    componentRuntime(libs.cose.java)
    componentRuntime(libs.json.canonicalization)
    componentRuntime(libs.bouncycastle.pkix)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, componentRuntime)
    dependsOn(componentRuntime)
    outputs.dir(mainClasses)
    doFirst {
        args("-Werror", "-java-parameters", "-no-stdlib", "-no-reflect", "-classpath", componentRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray())
    }
}

val catalogueFixtures by configurations.creating
dependencies { catalogueFixtures(project(path = ":svc-catalog", configuration = "catalogueTestFixtures")) }

val validationService = evaluationDependsOn(":svc-val")
val validationServiceClasses = validationService.layout.buildDirectory.dir("classes/main")
val opsEvidenceClasses = project(":ops-evidence").layout.buildDirectory.dir("classes/main")
val pidProvider = evaluationDependsOn(":svc-pid")
val pidProviderClasses = pidProvider.layout.buildDirectory.dir("classes/main")
val pidProviderResources = pidProvider.layout.buildDirectory.dir("resources/main")
val pidProviderTestClasses = pidProvider.layout.buildDirectory.dir("classes/test")
val walletProvider = project(":svc-wp")
val walletProviderClasses = walletProvider.layout.buildDirectory.dir("classes/main")
val walletProviderTestClasses = walletProvider.layout.buildDirectory.dir("classes/test")
val statusService = evaluationDependsOn(":svc-status")
val statusServiceJar = statusService.tasks.named<Jar>("membershipStatusJar").flatMap { it.archiveFile }
val mobileTestRuntime by configurations.creating
dependencies {
    mobileTestRuntime(project(path = ":svc-wp", configuration = "componentRuntime"))
    mobileTestRuntime(project(path = ":svc-wp", configuration = "databaseTestRuntime"))
}
val matchingClasses = project(":adp-match").layout.buildDirectory.dir("classes/main")
val crossServiceTestClasspath = files(
    validationServiceClasses,
    opsEvidenceClasses,
    pidProviderClasses,
    pidProviderResources,
    pidProviderTestClasses,
    walletProviderClasses,
    walletProviderTestClasses,
    mobileTestRuntime,
    matchingClasses,
)

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    dependsOn(
        compileKotlin,
        catalogueFixtures,
        validationService.tasks.named("compileKotlin"),
        ":ops-evidence:compileKotlin",
        pidProvider.tasks.named("compileKotlin"),
        pidProvider.tasks.named("processResources"),
        pidProvider.tasks.named("compileTestKotlin"),
        ":svc-wp:compileTestKotlin",
        mobileTestRuntime,
        ":adp-match:compileKotlin",
    )
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, catalogueFixtures, crossServiceTestClasspath)
    outputs.dir(testClasses)
    doFirst {
        args("-Werror", "-java-parameters", "-no-stdlib", "-no-reflect", "-classpath", files(mainClasses, componentRuntime, catalogueFixtures, crossServiceTestClasspath).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath},${pidProviderClasses.get().asFile.absolutePath},${pidProviderTestClasses.get().asFile.absolutePath},${walletProviderClasses.get().asFile.absolutePath},${walletProviderTestClasses.get().asFile.absolutePath},${statusServiceJar.get().asFile.absolutePath}",
            "-jvm-target", "25", *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray())
    }
}

val attestationProviderTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.attestationprovider.AttestationProviderTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, crossServiceTestClasspath)
    workingDir(rootProject.projectDir)
    systemProperty("bgow.attestation-provider.postgres-scratch", layout.buildDirectory.dir("pg").get().asFile.absolutePath)
    providers.gradleProperty("attestationProviderTestName").orNull?.let { args(it) }
}

tasks.register<JavaExec>("runAttestationProvider") {
    group = "application"
    dependsOn(compileKotlin, processResources)
    mainClass.set("bg.openwallet.attestationprovider.MainKt")
    classpath = files(mainClasses, mainResources, componentRuntime)
}

val attestationProviderCheck = tasks.named("check") { dependsOn(attestationProviderTest) }
rootProject.tasks.named("check") { dependsOn(attestationProviderCheck) }

val membershipIssuerTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.attestationprovider.MembershipIssuerTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, catalogueFixtures, crossServiceTestClasspath)
}
tasks.named("check") { dependsOn(membershipIssuerTest) }
