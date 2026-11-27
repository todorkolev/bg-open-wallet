plugins {
    base
}

// APP-OPERATOR foundation build root. BGOW-001.81 admits this component as an
// active SYNTHETIC_FULL_V1 manifest and build root, so the declared
// gradle/verification-metadata.xml row names a lock this project actually
// consumes: `componentRuntime` resolves already accepted locked coordinates
// from the provisioned repository, and dependency verification is the only
// admission for that resolution. BGOW-001.130 has since registered the
// operator-portal frontend as a root npm workspace, so this component consumes
// package-lock.json as well and its manifest carries both rows; that
// registration is no longer pending. Component functionality and new dependency
// coordinates stay with their own tasks.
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
    description = "Compiles the FULL-only operator portal and its BFF"
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=${temporaryDir.absolutePath}")
    inputs.files(mainSources, componentRuntime)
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
    description = "Compiles the APP-OPERATOR foundation and BFF regressions"
    dependsOn(compileKotlin)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=${temporaryDir.absolutePath}")
    inputs.files(testSources, mainClasses, componentRuntime)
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
    description = "Runs the APP-OPERATOR admitted-manifest foundation regressions"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.apps.operatorportal.ComponentFoundationTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    workingDir(repositoryRoot)
    systemProperty("bgow.repository.root", repositoryRoot.absolutePath)
}

val componentCheck = tasks.named("check") { dependsOn(foundationTest) }
rootProject.tasks.named("check") { dependsOn(componentCheck) }

val operatorBffTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Exercises the operator BFF over loopback HTTP and validates the static assets"
    dependsOn(compileTestKotlin)
    mainClass.set("bg.openwallet.apps.operatorportal.OperatorBffTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime)
    systemProperty("operator.static.root", componentRoot.resolve("static").absolutePath)
    systemProperty("jdk.httpclient.allowRestrictedHeaders", "host")
}
componentCheck.configure { dependsOn(operatorBffTest) }

tasks.register<Sync>("installOperatorBff") {
    group = "distribution"
    description = "Stages the operator BFF and its locked runtime dependencies for deployment"
    dependsOn(compileKotlin)
    into(layout.buildDirectory.dir("operator-bff"))
    from(mainClasses) { into("classes") }
    from(componentRuntime) { into("lib") }
    from("static") {
        include("index.html", "app.js", "style.css")
        into("static")
    }
}
