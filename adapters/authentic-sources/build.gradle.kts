plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val adapterRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val observationOutput = layout.buildDirectory.file("condition-observation.txt")
val mainSources = fileTree(adapterRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(adapterRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val catalogueRuntime by configurations.creating
dependencies { catalogueRuntime(project(path = ":svc-catalog", configuration = "catalogueRuntime")) }
val adapterRuntime = files(kotlinRuntime, catalogueRuntime)

val compileKotlin by tasks.registering(JavaExec::class) {
    dependsOn(catalogueRuntime)
    group = "build"
    description = "Compiles the ADP-REG Kotlin implementation with the pinned build-image compiler"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, adapterRuntime)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", adapterRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val catalogueFixtures by configurations.creating
val testCryptoRuntime by configurations.creating
dependencies {
    catalogueFixtures(project(path = ":svc-catalog", configuration = "catalogueTestFixtures"))
    testCryptoRuntime(libs.bouncycastle.pkix)
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-REG Kotlin unit tests"
    dependsOn(compileKotlin, catalogueFixtures)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, catalogueFixtures, testCryptoRuntime)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, adapterRuntime, catalogueFixtures, testCryptoRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val adapterTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs unit tests directly against the compiled ADP-REG Kotlin implementation"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.authenticsources.SyntheticAuthenticSourceAdapterTestKt")
    classpath = files(testClasses, mainClasses, adapterRuntime)
    workingDir(adapterRoot)
}

val regixTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs Bulgarian RegiX SOAP/XML + mTLS authentic-source adapter tests"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.authenticsources.RegiXAuthenticSourceAdapterTestKt")
    classpath = files(testClasses, mainClasses, adapterRuntime, testCryptoRuntime)
    workingDir(adapterRoot)
}

val conditionObservation by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Emits the adapter-produced snapshot and CTR-003 envelopes for independent condition checks"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.authenticsources.SyntheticAuthenticSourceAdapterTestKt")
    classpath = files(testClasses, mainClasses, adapterRuntime)
    args("condition-observation")
    environment("BGOW_CONDITION_OBSERVATION_OUTPUT", observationOutput.get().asFile.absolutePath)
    outputs.file(observationOutput)
    workingDir(adapterRoot)
}

val conditionTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Checks the pinned condition ledger and its independent observation/deferral harness"
    dependsOn(conditionObservation)
    commandLine("python3", "-B", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_conditions.py")
    environment("BGOW_CONDITION_OBSERVATION_OUTPUT", observationOutput.get().asFile.absolutePath)
    workingDir(adapterRoot)
}

val adpRegCheck = tasks.named("check") {
    dependsOn(adapterTest, regixTest, conditionTest)
}

rootProject.tasks.named("check") {
    dependsOn(adpRegCheck)
}

val catalogueSourcePolicyTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.authenticsources.CatalogueSourcePolicyTestKt")
    classpath = files(testClasses, mainClasses, adapterRuntime, catalogueFixtures)
}
tasks.named("check") { dependsOn(catalogueSourcePolicyTest) }
