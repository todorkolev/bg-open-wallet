plugins {
    base
}

val moduleRoot = projectDir
val repositoryInputRoot = File("/workspace").takeIf { it.isDirectory } ?: rootProject.projectDir
val pythonSources = fileTree(moduleRoot) { include("*.py") }
val releaseCandidateScratch = layout.buildDirectory.dir("scratch")

val releaseCandidateTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Materializes the exact fail-closed synthetic release-candidate assessment"
    inputs.files(pythonSources, moduleRoot.resolve("release-candidate-obligations.tsv"))
    workingDir(moduleRoot)
    environment("PYTHONDONTWRITEBYTECODE", "1")
    environment("BGOW_REPOSITORY_ROOT", repositoryInputRoot.absolutePath)
    environment("BGOW_RELEASE_CANDIDATE_SCRATCH", releaseCandidateScratch.get().asFile.absolutePath)
    environment("BGOW_RELEASE_CANDIDATE_TEST_FILTER", "")
    commandLine("python3", "-B", "test_release_candidate.py")
}

val releaseCandidateMutationTest by tasks.registering(Exec::class) {
    group = "verification"
    description = "Runs one filtered release-candidate mutation proof"
    inputs.files(pythonSources, moduleRoot.resolve("release-candidate-obligations.tsv"))
    workingDir(moduleRoot)
    environment("PYTHONDONTWRITEBYTECODE", "1")
    environment("BGOW_REPOSITORY_ROOT", repositoryInputRoot.absolutePath)
    environment("BGOW_RELEASE_CANDIDATE_SCRATCH", releaseCandidateScratch.get().asFile.absolutePath)
    environment("BGOW_RELEASE_CANDIDATE_MUTATION_MODE", "1")
    commandLine("python3", "-B", "test_release_candidate.py")
}

val releaseCandidateAssessment by tasks.registering(Exec::class) {
    group = "verification"
    description = "Prints the canonical project-evidence-only RC assessment"
    inputs.files(pythonSources)
    workingDir(moduleRoot)
    environment("PYTHONDONTWRITEBYTECODE", "1")
    environment("BGOW_REPOSITORY_ROOT", repositoryInputRoot.absolutePath)
    commandLine("python3", "-B", "release_candidate.py")
}

val releaseCandidateCheck = tasks.named("check") {
    dependsOn(releaseCandidateTest, releaseCandidateAssessment)
}

rootProject.tasks.named("check") {
    dependsOn(releaseCandidateCheck)
}
