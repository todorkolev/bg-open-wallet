pluginManagement {
    includeBuild("build-logic")
    repositories {
        // Empty by design. Foundation build logic is repository-owned and
        // component plugins must arrive with verified dependency metadata.
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Empty by design for the B10 skeleton.
    }
}

rootProject.name = "bg-open-wallet"

include(":adp-reg")
// The build entrypoint supplies writable /work and mounts repository sources
// read-only at /workspace; the module keeps all Gradle state/output under
// /cache and /work without copying sources during settings evaluation.
project(":adp-reg").projectDir = file("/work")
project(":adp-reg").buildFileName = "../workspace/adapters/authentic-sources/build.gradle.kts"
