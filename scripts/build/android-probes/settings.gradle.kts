pluginManagement {
    repositories {
        maven {
            url = uri("/dependencies/maven")
            metadataSources { gradleMetadata(); mavenPom(); artifact() }
        }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven {
            url = uri("/dependencies/maven")
            metadataSources { gradleMetadata(); mavenPom(); artifact() }
        }
    }
}
rootProject.name = "bgow-android-foundation-probe"
include(":probe-library", ":probe-app")
