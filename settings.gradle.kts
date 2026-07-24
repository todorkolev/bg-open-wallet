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
