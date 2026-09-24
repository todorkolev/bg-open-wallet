pluginManagement {
    includeBuild("build-logic")
    repositories {
        maven {
            name = "bgowProvisionedDependencies"
            url = uri("/dependencies/maven")
            metadataSources {
                gradleMetadata()
                mavenPom()
                artifact()
            }
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven {
            name = "bgowProvisionedDependencies"
            url = uri("/dependencies/maven")
            metadataSources {
                gradleMetadata()
                mavenPom()
                artifact()
            }
        }
    }
}

rootProject.name = "bg-open-wallet"

include(":adp-reg")
project(":adp-reg").projectDir = file("adapters/authentic-sources")

include(":gradle-project-root-proof")
project(":gradle-project-root-proof").projectDir = file("adapters/authentic-sources/gradle-project-root-proof")

include(":adp-idproof")
project(":adp-idproof").projectDir = file("adapters/identity-proofing")

include(":adp-rp-access-ca")
project(":adp-rp-access-ca").projectDir = file("adapters/rp-access-ca")

include(":adp-support")
project(":adp-support").projectDir = file("adapters/support-reporting")

// BGOW-001.81 admits the six SYNTHETIC_FULL_V1 build roots the component
// registry activates or adds. Each descriptor lives at its component root and
// resolves already accepted locked coordinates through this build.
include(":adp-match")
project(":adp-match").projectDir = file("adapters/identity-matching")

include(":adp-provider-notif")
project(":adp-provider-notif").projectDir = file("adapters/provider-notifications")

include(":adp-sca")
project(":adp-sca").projectDir = file("adapters/payment-sca")

include(":app-operator")
project(":app-operator").projectDir = file("apps/operator-portal")

include(":svc-catalog")
project(":svc-catalog").projectDir = file("services/catalogue")

include(":svc-preg")
project(":svc-preg").projectDir = file("services/provider-registry")

include(":adp-incident-notif")
project(":adp-incident-notif").projectDir = file("adapters/incident-notifications")

include(":ops-evidence")
project(":ops-evidence").projectDir = file("infra/evidence")

include(":ops-keys")
project(":ops-keys").projectDir = file("infra/key-management")

include(":ops-observability")
project(":ops-observability").projectDir = file("infra/observability")

include(":ops-iam")
project(":ops-iam").projectDir = file("infra/iam")

include(":app-and")
project(":app-and").projectDir = file("apps/android-wallet")

// BGOW-001.130 registers the Run 2 application and Keycloak-extension modules.
// :app-and stays the wallet core library at its existing root; :app-and-app is
// the Android application module that consumes it, and :app-verifier-android is
// registered beside the existing apps/verifier web application. The two
// Keycloak extension roots are a bounded JDK 21 / Kotlin 2.3.10 line, separate
// from the JDK 25 application toolchain. All four are empty registrations: the
// shells and extension implementations stay with their own tasks.
include(":app-and-app")
project(":app-and-app").projectDir = file("apps/android-wallet/app")

include(":app-verifier-android")
project(":app-verifier-android").projectDir = file("apps/verifier/android")

include(":keycloak-ops-keys-provider")
project(":keycloak-ops-keys-provider").projectDir = file("infra/iam/keycloak-ops-keys-provider")

include(":abca-extension")
project(":abca-extension").projectDir = file("services/pid-provider/abca-extension")

include(":svc-wp")
project(":svc-wp").projectDir = file("services/wallet-provider")

include(":svc-pid")
project(":svc-pid").projectDir = file("services/pid-provider")

include(":svc-rpreg")
project(":svc-rpreg").projectDir = file("services/rp-registry")

include(":svc-trust")
project(":svc-trust").projectDir = file("services/trust-publication")

include(":svc-status")
project(":svc-status").projectDir = file("services/status-service")

include(":svc-val")
project(":svc-val").projectDir = file("services/validation-service")

include(":svc-attest")
project(":svc-attest").projectDir = file("services/attestation-provider")

include(":svc-incident")
project(":svc-incident").projectDir = file("services/incident-orchestration")

include(":svc-verifier")
project(":svc-verifier").projectDir = file("services/verifier")

include(":verifier-local")
project(":verifier-local").projectDir = file("integration/verifier")

include(":accessibility-e2e")
project(":accessibility-e2e").projectDir = file("integration/accessibility")

include(":android-qualification")
project(":android-qualification").projectDir = file("integration/mobile/android-qualification")

include(":ios-qualification")
project(":ios-qualification").projectDir = file("integration/mobile/ios-qualification")

include(":final-review")
project(":final-review").projectDir = file("integration/control-plane/final-review")

include(":synthetic-control-plane")
project(":synthetic-control-plane").projectDir = file("integration/control-plane/synthetic-control-plane")

include(":onboarding-e2e")
project(":onboarding-e2e").projectDir = file("integration/onboarding")

include(":attest-e2e")
project(":attest-e2e").projectDir = file("integration/attestation")

include(":trust-status-e2e")
project(":trust-status-e2e").projectDir = file("integration/presentation/trust-status")

include(":lifecycle-teardown-e2e")
project(":lifecycle-teardown-e2e").projectDir = file("integration/presentation/lifecycle")

include(":online-presentation-e2e")
project(":online-presentation-e2e").projectDir = file("integration/presentation/online")

include(":proximity-presentation-e2e")
project(":proximity-presentation-e2e").projectDir = file("integration/presentation/proximity")

include(":portable-conformance-e2e")
project(":portable-conformance-e2e").projectDir = file("integration/presentation/conformance")

include(":device-signing-e2e")
project(":device-signing-e2e").projectDir = file("integration/qes/device-signing")

include(":disabled-capabilities-e2e")
project(":disabled-capabilities-e2e").projectDir = file("integration/qes/disabled-capabilities")

include(":recovery-migration-incidents-e2e")
project(":recovery-migration-incidents-e2e").projectDir = file("integration/recovery-migration-incidents")

include(":release-run-context")
project(":release-run-context").projectDir = file("integration/release/run-context")

include(":release-candidate")
project(":release-candidate").projectDir = file("integration/release/release-candidate")

val pendingProjectDescriptors = java.util.ArrayDeque(rootProject.children)
val registeredProjectDescriptors = mutableListOf<org.gradle.api.initialization.ProjectDescriptor>()
while (pendingProjectDescriptors.isNotEmpty()) {
    val descriptor = pendingProjectDescriptors.removeFirst()
    registeredProjectDescriptors += descriptor
    pendingProjectDescriptors.addAll(descriptor.children)
}

val registeredGradleProjectDirectories =
    registeredProjectDescriptors
        .map { descriptor -> descriptor.projectDir.resolve("build.gradle.kts").canonicalFile.parentFile }
        .toSet()

val repositoryRoots =
    buildSet {
        add(rootDir.canonicalFile)
        registeredProjectDescriptors.forEach { descriptor ->
            val relativeProjectPath = descriptor.projectDir.relativeTo(rootDir).toPath()
            var canonicalRepositoryRoot =
                descriptor.projectDir.resolve("build.gradle.kts").canonicalFile.parentFile
            repeat(relativeProjectPath.nameCount) {
                canonicalRepositoryRoot = canonicalRepositoryRoot.parentFile
            }
            add(canonicalRepositoryRoot)
        }
    }

val firstPartyGradleProjectDirectories =
    repositoryRoots
        .flatMap { repositoryRoot ->
            listOf("services", "adapters", "infra", "integration", "apps", "packages")
                .map(repositoryRoot::resolve)
                .filter(File::isDirectory)
                .flatMap { sourceRoot ->
                    sourceRoot.walkTopDown()
                        .onFail { path, exception ->
                            throw GradleException(
                                "Failed to inspect first-party Gradle project path ${path.invariantSeparatorsPath}: $exception",
                                exception,
                            )
                        }
                        .onEnter { directory ->
                            directory == sourceRoot ||
                                (!directory.resolve("settings.gradle.kts").isFile &&
                                    directory.name.let { segment ->
                                        segment !in setOf("build", "node_modules", ".gradle") &&
                                            !segment.startsWith(".")
                                    })
                        }
                        .filter { candidate -> candidate.isFile && candidate.name == "build.gradle.kts" }
                        .map { buildFile -> buildFile.canonicalFile.parentFile }
                        .toList()
                }
        }
        .toSet()

val unregisteredGradleProjectDirectories =
    (firstPartyGradleProjectDirectories - registeredGradleProjectDirectories)
        .map { projectDirectory ->
            repositoryRoots
                .mapNotNull { repositoryRoot ->
                    projectDirectory.toPath().takeIf { it.startsWith(repositoryRoot.toPath()) }
                        ?.let { projectDirectory.relativeTo(repositoryRoot).invariantSeparatorsPath }
                }
                .minBy(String::length)
        }
        .sorted()

check(unregisteredGradleProjectDirectories.isEmpty()) {
    "Unregistered Gradle project directories: ${unregisteredGradleProjectDirectories.joinToString(", ")}"
}
