import org.gradle.api.artifacts.verification.DependencyVerificationMode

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

check(file("gradle/verification-metadata.xml").isFile) {
    "Standalone Android verifier dependency verification metadata is missing."
}
check(gradle.startParameter.dependencyVerificationMode == DependencyVerificationMode.STRICT) {
    "The standalone Android verifier requires strict dependency verification."
}

rootProject.name = "verifier-android"
include(":proximity-core")
