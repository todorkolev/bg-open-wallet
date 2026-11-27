plugins {
    base
}

// ADP-MATCH foundation build root. BGOW-001.81 admits this component as an
// active SYNTHETIC_FULL_V1 manifest and build root, so the declared
// gradle/verification-metadata.xml row names a lock this project actually
// consumes: `componentRuntime` resolves already accepted locked coordinates
// from the provisioned repository, and dependency verification is the only
// admission for that resolution. Component functionality, new dependency
// coordinates and frontend workspace registration stay with their own tasks.
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val repositoryRoot = file("/workspace").takeIf { it.resolve("baseline/test-profiles/synthetic-full-v1.yaml").isFile }
    ?: rootProject.projectDir

val componentRuntime by configurations.creating

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.json.canonicalization)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the admitted the synthetic cross-border identity-matching adapter foundation"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", componentRuntime.asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the ADP-MATCH foundation regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, componentRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val foundationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the ADP-MATCH admitted-manifest foundation regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.identitymatching.ComponentFoundationTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    workingDir(repositoryRoot)
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
}

val identityMatcherTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the CTR-032 matching engine regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.adapters.identitymatching.SyntheticIdentityMatcherTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
}

val componentCheck = tasks.named("check") { dependsOn(foundationTest, identityMatcherTest) }
rootProject.tasks.named("check") { dependsOn(componentCheck) }
