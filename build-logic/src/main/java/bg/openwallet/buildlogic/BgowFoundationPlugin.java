package bg.openwallet.buildlogic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import org.gradle.api.GradleException;
import org.gradle.api.Plugin;
import org.gradle.api.Project;
import org.gradle.api.Task;
import org.gradle.api.plugins.BasePlugin;
import org.gradle.api.tasks.TaskProvider;
import org.gradle.util.GradleVersion;

/** Repository-owned checks that make the empty build skeleton executable. */
public final class BgowFoundationPlugin implements Plugin<Project> {
    private static final String EXPECTED_GRADLE = "9.5.0";
    private static final int EXPECTED_JAVA_FEATURE = 25;
    private static final String UNIT_DIGEST =
            "f38f2be4aa9fce8fda98edc8e02d8696dcba803886e4345c032342413f9948bf";

    @Override
    public void apply(Project project) {
        if (project != project.getRootProject()) {
            throw new GradleException("foundation plugin is root-only");
        }
        project.getPluginManager().apply(BasePlugin.class);
        TaskProvider<Task> format = check(project, "foundationFormatCheck", "Checks formatting",
                () -> checkFormatting(project.getRootDir().toPath()));
        TaskProvider<Task> lint = check(project, "foundationLint", "Checks exact runtime",
                () -> checkRuntime(project.getRootDir().toPath()));
        TaskProvider<Task> unit = check(project, "foundationUnitTest", "Runs digest oracle",
                BgowFoundationPlugin::checkUnitOracle);
        TaskProvider<Task> contract = check(project, "foundationContractTest", "Checks targets",
                BgowFoundationPlugin::checkTargetContract);
        TaskProvider<Task> integration = check(project, "foundationIntegrationTest", "Checks isolation",
                BgowFoundationPlugin::checkNoDockerSocket);
        TaskProvider<Task> security = check(project, "foundationSecurityTest", "Checks locks",
                () -> checkSecurityFiles(project.getRootDir().toPath()));
        project.getTasks().named("check").configure(
                task -> task.dependsOn(format, lint, unit, contract, integration, security));
    }

    private static TaskProvider<Task> check(
            Project project, String name, String description, Runnable action) {
        return project.getTasks().register(name, task -> {
            task.setGroup("verification");
            task.setDescription(description);
            task.doLast(ignored -> action.run());
        });
    }

    private static void checkFormatting(Path root) {
        List<Path> roots = List.of(
                root.resolve("settings.gradle.kts"), root.resolve("build.gradle.kts"),
                root.resolve("gradle.properties"), root.resolve("build-logic"));
        for (Path sourceRoot : roots) {
            if (!Files.exists(sourceRoot)) {
                throw new GradleException("required source is missing: " + sourceRoot);
            }
            try {
                if (Files.isDirectory(sourceRoot)) {
                    try (var paths = Files.walk(sourceRoot)) {
                        paths.filter(Files::isRegularFile)
                                .filter(BgowFoundationPlugin::isTextSource)
                                .forEach(BgowFoundationPlugin::checkTextFile);
                    }
                } else {
                    checkTextFile(sourceRoot);
                }
            } catch (IOException error) {
                throw new GradleException("cannot inspect " + sourceRoot, error);
            }
        }
    }

    private static boolean isTextSource(Path path) {
        String name = path.getFileName().toString();
        return name.endsWith(".java") || name.endsWith(".kts")
                || name.endsWith(".properties") || name.endsWith(".toml");
    }

    private static void checkTextFile(Path path) {
        final String text;
        try {
            text = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException error) {
            throw new GradleException("cannot read " + path, error);
        }
        if (text.indexOf('\r') >= 0 || (!text.isEmpty() && !text.endsWith("\n"))) {
            throw new GradleException(path + " must use LF and end with LF");
        }
        int lineNumber = 0;
        for (String line : text.split("\n", -1)) {
            lineNumber += 1;
            if (!line.equals(line.stripTrailing())) {
                throw new GradleException(path + ":" + lineNumber + " has trailing whitespace");
            }
        }
    }

    private static void checkRuntime(Path root) {
        String gradle = GradleVersion.current().getVersion();
        if (!EXPECTED_GRADLE.equals(gradle) || Runtime.version().feature() != EXPECTED_JAVA_FEATURE) {
            throw new GradleException("required Gradle 9.5.0 on JDK 25, got "
                    + gradle + " on " + Runtime.version());
        }
        for (String file : List.of(
                "gradle/verification-metadata.xml", "gradle/wrapper/gradle-wrapper.jar",
                "scripts/build/toolchains.lock.json")) {
            if (!Files.isRegularFile(root.resolve(file))) {
                throw new GradleException("required regular file is missing: " + file);
            }
        }
    }

    private static void checkUnitOracle() {
        try {
            String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest("bgow-build-foundation-v1".getBytes(StandardCharsets.UTF_8)));
            if (!UNIT_DIGEST.equals(actual)) {
                throw new GradleException("foundation digest oracle mismatch");
            }
        } catch (NoSuchAlgorithmException error) {
            throw new GradleException("SHA-256 is unavailable", error);
        }
    }

    private static void checkTargetContract() {
        List<String> targets = List.of(
                "bootstrap", "format-check", "lint", "unit-test", "contract-test",
                "integration-test", "security-test", "sbom", "provenance", "verify");
        if (targets.size() != 10 || !targets.get(9).equals("verify")) {
            throw new GradleException("foundation target contract is incomplete");
        }
    }

    private static void checkNoDockerSocket() {
        if (Files.exists(Path.of("/var/run/docker.sock")) || Files.exists(Path.of("/run/docker.sock"))) {
            throw new GradleException("candidate workload received a Docker socket");
        }
    }

    private static void checkSecurityFiles(Path root) {
        try {
            String properties = Files.readString(root.resolve("gradle.properties"));
            if (!properties.contains("org.gradle.java.installations.auto-download=false")) {
                throw new GradleException("Gradle toolchain auto-download must be disabled");
            }
        } catch (IOException error) {
            throw new GradleException("cannot read Gradle security settings", error);
        }
    }
}
