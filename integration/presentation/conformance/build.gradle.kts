plugins {
    base
}

val androidWallet = evaluationDependsOn(":app-and")
val keyManagement = evaluationDependsOn(":ops-keys")
val androidMain = androidWallet.layout.buildDirectory.dir("classes/main")
val kotlinVersion = "2.3.20"
val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-$kotlinVersion.jar"))
val androidRunnerClasses = layout.buildDirectory.dir("classes/android-conformance")
val androidRunnerSource = fileTree("src/main/kotlin") { include("**/*.kt") }
val yamlRuntime = keyManagement.configurations.named("testRuntime")
val yamlValidatorClasses = layout.buildDirectory.dir("classes/yaml-validator")
val yamlValidatorSource = fileTree("src/yaml/kotlin") { include("**/*.kt") }
val yamlValidator = layout.buildDirectory.file("bin/yaml-document-validator.jar")
val iosCoreSources = rootProject.fileTree("apps/ios-wallet/Sources/IOSWalletCore") { include("**/*.swift") }
val iosRunnerSource = file("Sources/IOSConformanceRunner/main.swift")
val iosRunner = layout.buildDirectory.file("bin/ios-conformance-runner")
val iosModuleCache = layout.buildDirectory.dir("swift-module-cache")
val sourceRepositoryRoot = file("build.gradle.kts").canonicalFile.parentFile.resolve("../../..").canonicalFile
val conformanceTestFile = sourceRepositoryRoot.resolve("packages/testkit/conformance/test/conformance.test.mjs")
val portableTestHome = layout.buildDirectory.dir("portable-test-home")

val compileAndroidConformanceRunner by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the Android/JCA portable conformance runner"
    dependsOn(androidWallet.tasks.named("compileKotlin"))
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(androidRunnerSource, androidMain)
    outputs.dir(androidRunnerClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(androidMain, kotlinRuntime).asPath,
            "-d", androidRunnerClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${androidMain.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *androidRunnerSource.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val androidConformanceRunnerJar by tasks.registering(Jar::class) {
    group = "build"
    description = "Builds the exact Android implementation bytes exercised by the portable suite"
    dependsOn(compileAndroidConformanceRunner)
    archiveFileName.set("android-conformance-runner.jar")
    destinationDirectory.set(layout.buildDirectory.dir("bin"))
    isReproducibleFileOrder = true
    isPreserveFileTimestamps = false
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(androidMain)
    from(androidRunnerClasses)
    from(zipTree(kotlinRuntime.singleFile))
}

val compileYamlDocumentValidator by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the duplicate-preserving YAML document validator"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(yamlValidatorSource, yamlRuntime)
    outputs.dir(yamlValidatorClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(kotlinRuntime, yamlRuntime).asPath,
            "-d", yamlValidatorClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *yamlValidatorSource.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val yamlDocumentValidatorJar by tasks.registering(Jar::class) {
    group = "build"
    description = "Builds the strict YAML document validator used by the portable suite"
    dependsOn(compileYamlDocumentValidator)
    archiveFileName.set(yamlValidator.get().asFile.name)
    destinationDirectory.set(layout.buildDirectory.dir("bin"))
    isReproducibleFileOrder = true
    isPreserveFileTimestamps = false
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(yamlValidatorClasses)
    from(zipTree(kotlinRuntime.singleFile))
    from({ zipTree(yamlRuntime.get().singleFile) })
}

val compileIosConformanceRunner by tasks.registering(Exec::class) {
    group = "build"
    description = "Compiles the independent iOS/Swift portable conformance runner"
    inputs.files(iosCoreSources, iosRunnerSource)
    outputs.file(iosRunner)
    doFirst {
        iosRunner.get().asFile.parentFile.mkdirs()
        iosModuleCache.get().asFile.mkdirs()
        environment("CLANG_MODULE_CACHE_PATH", iosModuleCache.get().asFile.absolutePath)
        environment("SWIFT_MODULECACHE_PATH", iosModuleCache.get().asFile.absolutePath)
        commandLine(
            "swiftc", "-swift-version", "6", "-warnings-as-errors", "-O",
            "-module-cache-path", iosModuleCache.get().asFile.absolutePath,
            "-o", iosRunner.get().asFile.absolutePath,
            *iosCoreSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
            iosRunnerSource.absolutePath,
            "-Xlinker", "-l:libcrypto.so.3",
        )
    }
}

val portableConformanceTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Runs the mandatory project portable producer/consumer conformance suite"
    dependsOn(androidConformanceRunnerJar, compileIosConformanceRunner, yamlDocumentValidatorJar)
    workingDir(rootProject.projectDir)
    environment("BGOW_ANDROID_CONFORMANCE_RUNNER", androidConformanceRunnerJar.flatMap { it.archiveFile }.get().asFile.absolutePath)
    environment("BGOW_IOS_CONFORMANCE_RUNNER", iosRunner.get().asFile.absolutePath)
    environment("BGOW_CONFORMANCE_JAVA", providers.systemProperty("java.home").get() + "/bin/java")
    environment("BGOW_YAML_DOCUMENT_VALIDATOR", yamlValidator.get().asFile.absolutePath)
    environment("HOME", portableTestHome.get().asFile.absolutePath)
    doFirst {
        portableTestHome.get().asFile.mkdirs()
    }
    commandLine("node", "--test", conformanceTestFile.absolutePath)
}

val portableConformanceCheck = tasks.named("check") {
    dependsOn(portableConformanceTest)
}

rootProject.tasks.named("check") {
    dependsOn(portableConformanceCheck)
}
