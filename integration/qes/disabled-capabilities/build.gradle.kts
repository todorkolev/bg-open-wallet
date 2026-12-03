plugins {
    base
}

val validation = evaluationDependsOn(":svc-val")
val verifier = evaluationDependsOn(":svc-verifier")
val androidWallet = evaluationDependsOn(":app-and")
val controlPlane = evaluationDependsOn(":synthetic-control-plane")

val validationMain = validation.layout.buildDirectory.dir("classes/main")
val verifierMain = verifier.layout.buildDirectory.dir("classes/main")
val androidMain = androidWallet.layout.buildDirectory.dir("classes/main")
val controlPlaneMain = controlPlane.layout.buildDirectory.dir("classes/main")
val opsKeysMain = rootProject.file("infra/key-management/build/classes/main")
val validationRuntime = validation.configurations.named("componentRuntime")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val repositoryInputRoot = File("/workspace").takeIf { it.isDirectory } ?: rootProject.projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val serviceClasspath = files(
    androidMain,
    validationMain,
    validationRuntime,
    verifierMain,
    controlPlaneMain,
    opsKeysMain,
    kotlinRuntime,
)

val componentCompiles = listOf(
    androidWallet.tasks.named("compileKotlin"),
    validation.tasks.named("compileKotlin"),
    verifier.tasks.named("compileKotlin"),
    controlPlane.tasks.named("compileKotlin"),
)

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the disabled-capability absence oracle"
    dependsOn(componentCompiles)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources, serviceClasspath)
    outputs.dir(mainClasses)
    doFirst {
        val outputDir = mainClasses.get().asFile
        check(!outputDir.exists() || outputDir.deleteRecursively()) {
            "Failed to clean stale classes in ${outputDir.absolutePath}"
        }
        outputDir.mkdirs()
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", serviceClasspath.asPath,
            "-d", outputDir.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles disabled-capability driven and absence regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources, mainClasses, serviceClasspath)
    outputs.dir(testClasses)
    doFirst {
        val outputDir = testClasses.get().asFile
        check(!outputDir.exists() || outputDir.deleteRecursively()) {
            "Failed to clean stale classes in ${outputDir.absolutePath}"
        }
        outputDir.mkdirs()
        val friendPaths = listOf(
            mainClasses.get().asFile.absolutePath,
            androidMain.get().asFile.absolutePath,
            validationMain.get().asFile.absolutePath,
            verifierMain.get().asFile.absolutePath,
            controlPlaneMain.get().asFile.absolutePath,
        ).joinToString(",")
        args(
            "-Werror", "-java-parameters", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, serviceClasspath).asPath,
            "-d", outputDir.absolutePath,
            "-Xfriend-paths=$friendPaths",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val disabledCapabilitiesTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Drives disabled gates and proves build/runtime absence"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.disabledcapabilities.DisabledCapabilitiesTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    environment("BGOW_DISABLED_CAPABILITIES_TEST_FILTER", "")
    systemProperty("bgow.disabled-capabilities.repository-root", repositoryInputRoot.absolutePath)
}

val disabledCapabilitiesMutationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Attacks every disabled-capability guard to prove it is load-bearing"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.disabledcapabilities.DisabledCapabilitiesTestKt")
    classpath = files(testClasses, mainClasses, serviceClasspath)
    workingDir(rootProject.projectDir)
    environment("BGOW_DISABLED_CAPABILITIES_TEST_FILTER", "mutation-load-bearing")
    systemProperty("bgow.disabled-capabilities.repository-root", repositoryInputRoot.absolutePath)
    val mutationHome = layout.buildDirectory.dir("tmp/mutation-home")
    doFirst {
        val directory = mutationHome.get().asFile
        directory.mkdirs()
        systemProperty("user.home", directory.absolutePath)
        systemProperty("jansi.tmpdir", directory.absolutePath)
    }
}

val disabledCapabilitiesCheck = tasks.named("check") {
    dependsOn(disabledCapabilitiesTest, disabledCapabilitiesMutationTest)
}

rootProject.tasks.named("check") {
    dependsOn(disabledCapabilitiesCheck)
}
