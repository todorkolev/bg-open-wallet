pluginManagement {
    repositories {
        val provisioned = file("/dependencies/maven")
        if (provisioned.isDirectory) {
            maven {
                url = uri(provisioned)
                metadataSources {
                    gradleMetadata()
                    mavenPom()
                    artifact()
                }
            }
        } else {
            google()
            mavenCentral()
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        val provisioned = file("/dependencies/maven")
        if (provisioned.isDirectory) {
            maven {
                url = uri(provisioned)
                metadataSources {
                    gradleMetadata()
                    mavenPom()
                    artifact()
                }
            }
        } else {
            google()
            mavenCentral()
        }
    }
    versionCatalogs {
        create("libs") { from(files("../../../gradle/libs.versions.toml")) }
    }
}

rootProject.name = "verifier-android"
include(":proximity-core")
