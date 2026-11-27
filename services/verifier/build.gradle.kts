plugins {
    base
}

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val componentRoot = projectDir
val validator = evaluationDependsOn(":svc-val")
val paymentAdapter = evaluationDependsOn(":adp-sca")
val validatorDependencies = files(
    paymentAdapter.layout.buildDirectory.dir("classes/main"),
    paymentAdapter.configurations.named("componentRuntime"),
    validator.layout.buildDirectory.dir("classes/main"),
    validator.configurations.named("componentRuntime"),
    project(":ops-keys").layout.buildDirectory.dir("classes/main"),
    project(":ops-evidence").layout.buildDirectory.dir("classes/main"),
    kotlinRuntime,
)
val validatorCompile = validator.tasks.named("compileKotlin")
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

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles SVC-VERIFIER and its SVC-VAL adapter"
    dependsOn(validatorCompile, paymentAdapter.tasks.named("compileKotlin"))
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, validatorDependencies)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect", "-classpath", validatorDependencies.asPath,
            "-d", mainClasses.get().asFile.absolutePath, "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles SVC-VERIFIER regression tests"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, mainClasses, validatorDependencies)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect", "-classpath", files(mainClasses, validatorDependencies).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val verifierTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs SVC-VERIFIER request, retention, validation and absence proofs"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.verifier.VerifierTestKt")
    classpath = files(testClasses, mainClasses, validatorDependencies)
    workingDir(rootProject.projectDir)
    providers.gradleProperty("verifierTestName").orNull?.let { args("--test", it) }
}

val verifierCheck = tasks.named("check") { dependsOn(verifierTest) }
rootProject.tasks.named("check") { dependsOn(verifierCheck) }

tasks.register("writePortalFixtureClasspath") {
    dependsOn(compileTestKotlin)
    val runtime = files(testClasses, mainClasses, validatorDependencies)
    val destination = layout.buildDirectory.file("portal-fixture-classpath.txt")
    inputs.files(runtime)
    outputs.file(destination)
    doLast { destination.get().asFile.writeText(runtime.asPath + "\n") }
}
