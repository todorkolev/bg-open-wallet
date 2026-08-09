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
project(":adp-reg").projectDir = file("adapters/authentic-sources")

include(":gradle-project-root-proof")
project(":gradle-project-root-proof").projectDir = file("adapters/authentic-sources/gradle-project-root-proof")

include(":adp-idproof")
project(":adp-idproof").projectDir = file("adapters/identity-proofing")

include(":ops-keys")
project(":ops-keys").projectDir = file("infra/key-management")

include(":ops-observability")
project(":ops-observability").projectDir = file("infra/observability")
