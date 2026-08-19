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
val accessCaClasses = project(":adp-rp-access-ca").layout.buildDirectory.dir("classes/main")
val repositoryRoot = file("/workspace").takeIf { it.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml").isFile }
    ?: rootProject.projectDir
val canonicalProfile = repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")

val componentRuntime by configurations.creating

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.spring.boot.starter.webflux)
    componentRuntime(libs.json.canonicalization)
    componentRuntime(libs.bouncycastle.pkix)
}

val processResources by tasks.registering(Sync::class) {
    from(componentRoot.resolve("src/main/resources"))
    from(canonicalProfile) { into("canonical") }
    into(mainResources)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the signed synthetic RP registry"
    dependsOn(":ops-keys:compileKotlin", ":adp-rp-access-ca:compileKotlin")
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(componentRuntime, opsKeysClasses, accessCaClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles RP registry HTTP and recovery regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, componentRuntime, opsKeysClasses, accessCaClasses).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val rpRegistryTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs deployed-composition RP registry regressions"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.rpreg.RpRegistryTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime, opsKeysClasses, accessCaClasses)
    workingDir(repositoryRoot)
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Dio.netty.native.workdir=/work/netty")
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
    systemProperty("bgow.rp-registry.test-scratch", layout.buildDirectory.dir("synthetic-tls").get().asFile.absolutePath)
    systemProperty(
        "bgow.rp-registry.main-classpath",
        files(mainClasses, mainResources, componentRuntime, opsKeysClasses, accessCaClasses).asPath,
    )
    providers.gradleProperty("rpRegistryTestName").orNull?.let { args("--test", it) }
}

val rpRegistryCheck = tasks.named("check") { dependsOn(rpRegistryTest) }
rootProject.tasks.named("check") { dependsOn(rpRegistryCheck) }
