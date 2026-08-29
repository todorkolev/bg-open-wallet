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
val opsKeys = evaluationDependsOn(":ops-keys")
val opsEvidence = evaluationDependsOn(":ops-evidence")
val opsKeysClasses = opsKeys.layout.buildDirectory.dir("classes/main")
val opsEvidenceClasses = opsEvidence.layout.buildDirectory.dir("classes/main")
val opsKeysCompile = opsKeys.tasks.named("compileKotlin")
val opsEvidenceCompile = opsEvidence.tasks.named("compileKotlin")

val componentRuntime by configurations.creating

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.cose.java)
    componentRuntime(libs.bouncycastle.pkix)
    componentRuntime(libs.json.canonicalization)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles stateless SVC-VAL using the pinned build-image Kotlin runtime"
    dependsOn(opsKeysCompile, opsEvidenceCompile)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(componentRuntime, opsKeysClasses, opsEvidenceClasses).asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles SVC-VAL in-process regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, componentRuntime, opsKeysClasses, opsEvidenceClasses).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val validationServiceTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs SVC-VAL typed validation and boundary regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.validationservice.ValidationServiceTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime, opsKeysClasses, opsEvidenceClasses)
    workingDir(rootProject.projectDir)
    providers.gradleProperty("validationServiceTestName").orNull?.let { args("--test", it) }
}

val validationServiceCheck = tasks.named("check") { dependsOn(validationServiceTest) }
rootProject.tasks.named("check") { dependsOn(validationServiceCheck) }
