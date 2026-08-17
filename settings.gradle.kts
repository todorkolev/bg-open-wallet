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

include(":ops-keys")
project(":ops-keys").projectDir = file("infra/key-management")

include(":ops-observability")
project(":ops-observability").projectDir = file("infra/observability")

include(":svc-wp")
project(":svc-wp").projectDir = file("services/wallet-provider")

include(":svc-pid")
project(":svc-pid").projectDir = file("services/pid-provider")

include(":svc-rpreg")
project(":svc-rpreg").projectDir = file("services/rp-registry")
