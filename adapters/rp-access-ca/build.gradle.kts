plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val opsKeysClasses = project(":ops-keys").layout.buildDirectory.dir("classes/main")
val repositoryRoot = file("/workspace").takeIf { it.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml").isFile }
    ?: rootProject.projectDir

val componentRuntime by configurations.creating

dependencies {
    componentRuntime(libs.bouncycastle.pkix)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the isolated synthetic RP access CA"
    dependsOn(":ops-keys:compileKotlin")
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
            "-classpath", files(kotlinRuntime, componentRuntime, opsKeysClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles RP access CA X.509 and CRL contract regressions"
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
            "-classpath", files(mainClasses, kotlinRuntime, componentRuntime, opsKeysClasses).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val rpAccessCaTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs RFC 5280 profile, custody and refusal regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.rpaccessca.RpAccessCaTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime, componentRuntime, opsKeysClasses)
    workingDir(componentRoot)
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
    providers.gradleProperty("rpAccessCaTestName").orNull?.let { args("--test", it) }
}

val rpAccessCaDockerContractTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the Docker-sealed issuance/revocation/no-route contract suite"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.rpaccessca.RpAccessCaTestKt")
    classpath = files(testClasses, mainClasses, kotlinRuntime, componentRuntime, opsKeysClasses)
    workingDir(componentRoot)
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
    args("--suite", "docker-contract")
}

val rpAccessCaCheck = tasks.named("check") {
    dependsOn(rpAccessCaTest, rpAccessCaDockerContractTest)
}

rootProject.tasks.named("check") {
    dependsOn(rpAccessCaCheck)
}
