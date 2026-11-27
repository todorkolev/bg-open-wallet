plugins {
    base
}

// SVC-CATALOG foundation build root. BGOW-001.81 admits this component as an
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
    componentRuntime("tools.jackson.core:jackson-databind:3.1.4")
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles the admitted the common synthetic catalogue service foundation"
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
    description = "Compiles the SVC-CATALOG foundation regressions"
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
    description = "Runs the SVC-CATALOG admitted-manifest foundation regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.services.catalogue.ComponentFoundationTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    workingDir(repositoryRoot)
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
}

val componentCheck = tasks.named("check") { dependsOn(foundationTest) }
rootProject.tasks.named("check") { dependsOn(componentCheck) }

// Export the shared CTR-031 verifier alongside its locked runtime dependencies.
val catalogueRuntime by configurations.creating {
    extendsFrom(componentRuntime)
    isCanBeConsumed = true
    isCanBeResolved = false
}
val catalogueJar by tasks.registering(Jar::class) {
    dependsOn(compileKotlin)
    from(mainClasses)
}
artifacts.add(catalogueRuntime.name, catalogueJar)

val catalogueTestFixtures by configurations.creating {
    isCanBeConsumed = true
    isCanBeResolved = false
}
val catalogueTestFixturesJar by tasks.registering(Jar::class) {
    dependsOn(compileTestKotlin)
    from(testClasses) { include("**/CatalogueFixture*.class", "**/FixtureClock*.class") }
    archiveClassifier = "test-fixtures"
}
artifacts.add(catalogueTestFixtures.name, catalogueTestFixturesJar)

val cataloguePublicationTest by tasks.registering(JavaExec::class) {
    group = "verification"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.services.catalogue.CataloguePublicationTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
}
tasks.named("check") { dependsOn(cataloguePublicationTest) }
