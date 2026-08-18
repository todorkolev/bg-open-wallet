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

val processResources by tasks.registering(Sync::class) {
    from(canonicalProfile) { into("canonical") }
    into(mainResources)
}

dependencies {
    componentRuntime(libs.kotlin.stdlib)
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
    inputs.files(mainSources)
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
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args("-Werror", "-java-parameters", "-no-stdlib", "-no-reflect", "-classpath", files(mainClasses, componentRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath, "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25", *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray())
    }
}

val attestationProviderTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin, processResources)
    mainClass.set("bg.openwallet.attestationprovider.AttestationProviderTestKt")
    classpath = files(testClasses, mainClasses, mainResources, componentRuntime)
    workingDir(rootProject.projectDir)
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
