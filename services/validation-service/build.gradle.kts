import org.gradle.api.attributes.java.TargetJvmEnvironment

plugins {
    base
}

val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")
val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })
val componentRoot = projectDir
val mainClasses = layout.buildDirectory.dir("classes/main")
val testClasses = layout.buildDirectory.dir("classes/test")
val workerJavaHome = layout.buildDirectory.dir("distributions/longfellow-age-proof-worker-jre")
val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }
val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }
val opsKeys = evaluationDependsOn(":ops-keys")
val opsEvidence = evaluationDependsOn(":ops-evidence")
val opsKeysClasses = opsKeys.layout.buildDirectory.dir("classes/main")
val opsEvidenceClasses = opsEvidence.layout.buildDirectory.dir("classes/main")
val opsKeysCompile = opsKeys.tasks.named("compileKotlin")
val opsEvidenceCompile = opsEvidence.tasks.named("compileKotlin")

val componentRuntime by configurations.creating
val longfellowRuntime by configurations.creating {
    isCanBeConsumed = false
    // The isolated worker uses Multipaz's local mdoc and cryptography APIs.
    exclude(group = "io.ktor", module = "ktor-client-java")
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
        attribute(TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE, objects.named(TargetJvmEnvironment.STANDARD_JVM))
        attribute(Attribute.of("org.jetbrains.kotlin.platform.type", String::class.java), "jvm")
    }
}

dependencies {
    componentRuntime(libs.kotlin.stdlib)
    componentRuntime(libs.cose.java)
    componentRuntime(libs.bouncycastle.pkix)
    componentRuntime(libs.json.canonicalization)
    longfellowRuntime(libs.kotlin.stdlib)
    longfellowRuntime(libs.multipaz)
    longfellowRuntime(libs.multipaz.longfellow)
}

val compileKotlin by tasks.registering(JavaExec::class) {
    group = "build"
    description = "Compiles stateless SVC-VAL using the pinned build-image Kotlin runtime"
    dependsOn(opsKeysCompile, opsEvidenceCompile)
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    classpath = compilerClasspath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")
    inputs.files(mainSources)
    inputs.files(componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses)
        .withNormalizer(ClasspathNormalizer::class.java)
    outputs.dir(mainClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses).asPath,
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
    inputs.files(mainClasses, componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses)
        .withNormalizer(ClasspathNormalizer::class.java)
    outputs.dir(testClasses)
    doFirst {
        args(
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", files(mainClasses, componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${mainClasses.get().asFile.absolutePath}", "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        )
    }
}

val longfellowAgeProofWorkerJar by tasks.registering(Jar::class) {
    dependsOn(compileKotlin)
    archiveBaseName.set("longfellow-age-proof-worker")
    manifest.attributes["Main-Class"] = "bg.openwallet.validationservice.LongfellowAgeProofWorkerKt"
    from(mainClasses) { include("bg/openwallet/validationservice/LongfellowAgeProofWorkerKt*") }
    from({ longfellowRuntime.map { zipTree(it) } }) {
        exclude("META-INF/MANIFEST.MF", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "nativeLibs/macos-*/**")
    }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}

val longfellowAgeProofWorkerJre by tasks.registering(Exec::class) {
    // HotSpot maps its entire module image. Keep address space available for the native circuit.
    val buildJdk = file(System.getProperty("java.home"))
    val jlink = buildJdk.resolve("bin/jlink")
    inputs.files(jlink, buildJdk.resolve("jmods/java.base.jmod"))
    outputs.dir(workerJavaHome)
    commandLine(jlink, "--add-modules", "java.base", "--no-header-files", "--no-man-pages",
        "--output", workerJavaHome.get().asFile)
    doFirst { delete(workerJavaHome) }
}

tasks.named("assemble") { dependsOn(longfellowAgeProofWorkerJar, longfellowAgeProofWorkerJre) }

val validationServiceTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs SVC-VAL typed validation and boundary regressions"
    dependsOn(compileTestKotlin, longfellowAgeProofWorkerJar, longfellowAgeProofWorkerJre)
    mainClass.set("bg.openwallet.validationservice.ValidationServiceTestKt")
    classpath = files(testClasses, mainClasses, componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    val nativeScratch = layout.buildDirectory.dir("native-test-scratch").get().asFile
    systemProperty("java.io.tmpdir", nativeScratch.absolutePath)
    doFirst { nativeScratch.mkdirs() }
    systemProperty("bgow.age-proof.worker", longfellowAgeProofWorkerJar.flatMap { it.archiveFile }.get().asFile.absolutePath)
    systemProperty("bgow.age-proof.worker.java", workerJavaHome.get().file("bin/java").asFile.absolutePath)
    workingDir(rootProject.projectDir)
    providers.gradleProperty("validationServiceTestName").orNull?.let { args("--test", it) }
}

val run by tasks.registering(JavaExec::class) {
    group = "application"
    description = "Runs the stateless SVC-VAL HTTP launcher; trust anchors come only from BGOW_VAL_* configuration"
    dependsOn(compileKotlin)
    mainClass.set("bg.openwallet.validationservice.MainKt")
    classpath = files(mainClasses, componentRuntime, longfellowRuntime, opsKeysClasses, opsEvidenceClasses)
    jvmArgs("-Dsun.net.httpserver.maxReqTime=30", "-Dsun.net.httpserver.maxRspTime=30")
}

val validationServiceCheck = tasks.named("check") { dependsOn(validationServiceTest) }
rootProject.tasks.named("check") { dependsOn(validationServiceCheck) }
