plugins {
    base
}

val androidWallet = evaluationDependsOn(":app-and")
val androidWalletMain = androidWallet.layout.buildDirectory.dir("classes/main")
val androidWalletCompile = androidWallet.tasks.named("compileKotlin")

val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val moduleRoot = projectDir
val repositoryRoot = rootProject.projectDir
val observableRepositoryRoot = file("/workspace").takeIf {
    it.resolve("package-lock.json").isFile &&
        it.resolve("apps/selfcare-portal/static/index.html").isFile &&
        it.resolve("apps/verifier/static/index.html").isFile
} ?: repositoryRoot
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val mainSources = fileTree(moduleRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(moduleRoot.resolve("src/test/kotlin")) { include("**/*.kt") }

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the accessibility evidence parsers"
    dependsOn(androidWalletCompile)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(androidWalletMain, kotlinRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val compileTestKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the bilingual critical-flow accessibility regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(testSources)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, androidWalletMain, kotlinRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val accessibilityCoreTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs canon, coverage, deferral, claim-boundary and Android-core accessibility regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.integration.accessibility.AccessibilityTestKt")
    classpath = files(testClasses, mainClasses, androidWalletMain, kotlinRuntime)
    workingDir(moduleRoot)
    providers.gradleProperty("accessibilityTestName").orNull?.let { args("--test", it) }
}

val webAccessibilityTest by tasks.registering(Exec::class) {
    dependsOn(":svc-verifier:writePortalFixtureClasspath", ":svc-wp:writePortalFixtureClasspath")
    environment("BGOW_PORTAL_FIXTURES_PREPARED", "1")
    environment("BGOW_PORTAL_FIXTURE_BUILD_ROOT", repositoryRoot.absolutePath)
    group = "verification"
    description = "Runs exact axe and deterministic CDP accessibility checks over both web applications"
    workingDir(moduleRoot)
    executable("node")
    args(moduleRoot.resolve("browser-suite.mjs").absolutePath, observableRepositoryRoot.absolutePath)
    providers.gradleProperty("webAccessibilityTestName").orNull?.let { args("--test", it) }
    inputs.files(
        fileTree(moduleRoot) { include("*.mjs") },
        repositoryRoot.resolve("package-lock.json"),
        repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"),
        observableRepositoryRoot.resolve("apps/selfcare-portal/static"),
        observableRepositoryRoot.resolve("apps/verifier/static"),
    )
}

val iosAccessibilityCoreTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Executes the shipped iOS shell accessibility semantics through XCTest"
    workingDir(moduleRoot)
    val swiftHome = layout.buildDirectory.dir("swift-home")
    val swiftCache = layout.buildDirectory.dir("swift-cache")
    val swiftModuleCache = layout.buildDirectory.dir("swift-module-cache")
    val swiftTmp = layout.buildDirectory.dir("swift-tmp")
    doFirst {
        swiftHome.get().asFile.mkdirs()
        swiftCache.get().asFile.mkdirs()
        swiftModuleCache.get().asFile.mkdirs()
        swiftTmp.get().asFile.mkdirs()
    }
    environment("HOME", swiftHome.get().asFile.absolutePath)
    environment("XDG_CACHE_HOME", swiftCache.get().asFile.absolutePath)
    environment("CLANG_MODULE_CACHE_PATH", swiftModuleCache.get().asFile.absolutePath)
    environment("SWIFTPM_MODULECACHE_OVERRIDE", swiftModuleCache.get().asFile.absolutePath)
    environment("TMPDIR", swiftTmp.get().asFile.absolutePath)
    commandLine(
        "swift", "test",
        "--package-path", repositoryRoot.resolve("apps/ios-wallet").absolutePath,
        "--filter", "IOSWalletCoreTests.testAC1BilingualAccessibleShellEncryptedBoundariesAndPayloadFreeTelemetry",
    )
}

val accessibilityCheck = tasks.named("check") {
    dependsOn(accessibilityCoreTest, webAccessibilityTest, iosAccessibilityCoreTest)
}
rootProject.tasks.named("check") { dependsOn(accessibilityCheck) }
