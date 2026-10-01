package bg.openwallet.infra.keys

import java.nio.charset.StandardCharsets
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.jar.JarFile

private const val MATERIAL_CLASS = "bg/openwallet/infra/keys/TypedKeyBroker"
private val preMigrationConsumers = setOf(
    "ADP-RP-ACCESS-CA", "OPS-EVIDENCE", "SVC-RPREG", "SVC-STATUS", "SVC-TRUST", "SVC-VAL",
)

// Every top-level directory that holds a COMPONENT.yaml registered by scripts/build/component_registry.py.
private val componentAreas = listOf("adapters", "apps", "infra", "integration", "packages", "services")
private val vacuityAreas = listOf("adapters", "apps", "infra", "packages", "services")
private val skippedDirectories = setOf(".git", ".gradle", ".worktrees", "build", "node_modules")

internal data class RegisteredComponent(val id: String, val dir: Path)

private fun componentId(manifest: Path): String = Regex("\"component_id\"\\s*:\\s*\"([^\"]+)\"")
    .find(Files.readString(manifest))?.groupValues?.get(1) ?: error("component ID missing: $manifest")

/** The real repository behind a module directory: the sealed build lane links each project entry into it. */
internal fun repositoryOf(moduleRoot: Path): Path = moduleRoot.resolve("build.gradle.kts").toRealPath().parent.parent.parent

/** Every registered component below [repository], found by its manifest and never through a mirror or a fixed list. */
internal fun registeredComponents(repository: Path): List<RegisteredComponent> {
    val found = ArrayList<RegisteredComponent>()
    for (area in componentAreas) {
        val root = repository.resolve(area)
        if (!Files.isDirectory(root)) continue
        Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes) =
                if (dir.fileName.toString() in skippedDirectories) FileVisitResult.SKIP_SUBTREE else FileVisitResult.CONTINUE

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (file.fileName.toString() == "COMPONENT.yaml") found += RegisteredComponent(componentId(file), file.parent)
                return FileVisitResult.CONTINUE
            }
        })
    }
    return found
}

/**
 * The JVM main sources the source half reads: every `.kt` and `.java` below any `src/main` of every registered component
 * other than OPS-KEYS and the six pre-migration consumers, nested Gradle projects included.
 */
internal fun mainSourcesToExamine(components: List<RegisteredComponent>): List<Pair<RegisteredComponent, Path>> {
    val found = ArrayList<Pair<RegisteredComponent, Path>>()
    for (component in components) {
        if (component.id == "OPS-KEYS" || component.id in preMigrationConsumers) continue
        // The whole component directory, like the C12 guard: Gradle projects nested below a component keep their own src/main.
        Files.walkFileTree(component.dir, object : SimpleFileVisitor<Path>() {
            // A directory named build or node_modules BELOW a src directory is a package, i.e. source: it is never skipped.
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes) = when {
                dir == component.dir -> FileVisitResult.CONTINUE
                component.dir.relativize(dir).none { it.toString() == "src" } && dir.fileName.toString() in skippedDirectories -> FileVisitResult.SKIP_SUBTREE
                Files.isRegularFile(dir.resolve("COMPONENT.yaml")) -> FileVisitResult.SKIP_SUBTREE
                else -> FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                val relative = component.dir.relativize(file).toString().replace('\\', '/')
                if (("/$relative").contains("/src/main/") && (relative.endsWith(".kt") || relative.endsWith(".java"))) found += component to file
                return FileVisitResult.CONTINUE
            }
        })
    }
    return found
}

/**
 * Source half: no registered component other than OPS-KEYS and the six pre-migration consumers may reference the
 * in-process implementation from main source, read in the real repository below [repository].
 */
internal fun assertNoInProcessBrokerReference(repository: Path) {
    val components = registeredComponents(repository)
    for (area in vacuityAreas) {
        check(components.any { it.dir.startsWith(repository.resolve(area)) }) {
            "guard saw no registered component below $area/: it proved nothing"
        }
    }
    for ((component, file) in mainSourcesToExamine(components)) {
        check(!String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1).contains("TypedKeyBroker")) {
            "unmigrated main-source key material reference in ${component.id}: " + component.dir.relativize(file).toString().replace('\\', '/')
        }
    }
}

/**
 * Compiled half, run by `opsKeysCompiledBoundary` after every registered component has compiled: [classDirs] are the
 * directories Gradle's own compileKotlin tasks wrote, each with the real directory of the project that wrote it (a registered
 * component or a Gradle project nested below one). A directory that does not exist is a task that wrote nothing; a scan that
 * reads no class at all proved nothing.
 */
internal data class CompiledOutput(val classes: Path, val project: Path, val ran: Boolean)

internal fun assertNoCompiledBrokerReference(outputs: List<CompiledOutput>) {
    var scanned = 0
    for ((dir, project, ran) in outputs) {
        if (!Files.isDirectory(dir)) {
            check(!ran) { "the compile task of $project ran but wrote no class directory: a skip is never assumed" }
            continue
        }
        if (ran) check(Files.walk(dir).use { paths -> paths.anyMatch { it.toString().endsWith(".class") } }) {
            "the compile task of $project ran but wrote no class: a skip is never assumed"
        }
        // The component is named by the REAL project directory: in the sealed lane the build directory's own ancestors only mirror Gradle projects.
        val manifest = generateSequence(project) { it.parent }.map { it.resolve("COMPONENT.yaml") }.firstOrNull { Files.isRegularFile(it) }
            ?: error("project directory is outside every registered component: $project")
        val id = componentId(manifest)
        if (id == "OPS-KEYS" || id in preMigrationConsumers) continue
        Files.walk(dir).use { paths ->
            paths.filter { Files.isRegularFile(it) && it.toString().endsWith(".class") }.forEach { file ->
                scanned++
                check(!String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1).contains(MATERIAL_CLASS)) {
                    "unmigrated main-class key material reference in $id: ${dir.relativize(file).toString().replace('\\', '/')}"
                }
            }
        }
    }
    check(scanned > 0) { "the compiled-class guard read no class of any other registered component: it proved nothing" }
}

/** The source guard as the build runs it. */
internal fun assertGuardForModule(moduleRoot: Path) = assertNoInProcessBrokerReference(repositoryOf(moduleRoot))

/** The shipped client has its own compile closure, not a filtered broker jar. */
internal fun testDeployableClientBoundary(moduleRoot: Path) {
    val jar = moduleRoot.resolve("build/libs/ops-keys-client.jar")
    check(Files.isRegularFile(jar)) { "deployable client jar is missing" }
    JarFile(jar.toFile()).use { archive ->
        val classes = archive.entries().asSequence().filter { it.name.endsWith(".class") }.toList()
        check(classes.isNotEmpty()) { "deployable client jar is empty" }
        check(classes.any { it.name.endsWith("RemoteKeyBrokerClient.class") }) { "remote client was not packaged" }
        for (entry in classes) {
            check(!entry.name.contains("TypedKeyBroker") && !entry.name.contains("SoftHsmToken") &&
                !entry.name.contains("Pkcs11KeyBroker") && !entry.name.contains("BootstrapCaServer")) {
                "in-process key material entered the client jar: ${entry.name}"
            }
            val bytes = archive.getInputStream(entry).use { it.readAllBytes() }
            check(!String(bytes, StandardCharsets.ISO_8859_1).contains(MATERIAL_CLASS)) {
                "client class references in-process key material: ${entry.name}"
            }
        }
    }
    assertGuardForModule(moduleRoot)
}

/** Shows both halves can fail, for the stated component, in every registered area and in the lane's mirror layout. */
internal fun testDeliveryBoundaryGuardRegression(moduleRoot: Path) {
    val build = moduleRoot.resolve("build").also { Files.createDirectories(it) }
    val work = Files.createTempDirectory(build, "guard-regression-")
    try {
        // Written out here, not taken from the guard's own constants, so a guard that loses a root cannot lose its test with it.
        val registeredAreas = listOf("adapters", "apps", "infra", "integration", "packages", "services")
        fun write(file: Path, text: String) { Files.createDirectories(file.parent); Files.writeString(file, text) }
        fun component(repository: Path, dir: String, id: String, source: String = "class Clean", classes: String? = null,
            gradle: Boolean = true) {
            write(repository.resolve("$dir/COMPONENT.yaml"), "{\"component_id\": \"$id\"}\n")
            if (gradle) write(repository.resolve("$dir/build.gradle.kts"), "plugins { base }\n")
            write(repository.resolve("$dir/src/main/kotlin/X.kt"), source)
            if (classes != null) write(repository.resolve("$dir/build/classes/main/X.class"), classes)
        }
        val exemptClasses = listOf("infra/key-management", "services/rp-registry", "adapters/rp-access-ca")
        fun tree(name: String, area: String? = null, source: String = "class Clean", classes: String? = null): Path {
            val repository = work.resolve(name)
            // Only some components are Gradle projects, as in the repository: the others never appear in the lane's mirror.
            for (a in registeredAreas - "integration") component(repository, "$a/probe", a.uppercase().take(3) + "-PROBE",
                gradle = a in setOf("adapters", "services"))
            component(repository, "infra/key-management", "OPS-KEYS", "val b: TypedKeyBroker? = null", "TypedKeyBroker")
            for ((dir, id) in listOf("services/rp-registry" to "SVC-RPREG", "adapters/rp-access-ca" to "ADP-RP-ACCESS-CA")) {
                component(repository, dir, id, "val b: TypedKeyBroker? = null", MATERIAL_CLASS)
            }
            if (area != null) component(repository, "$area/offender", "OFFENDER-${area.uppercase()}", source, classes)
            return repository
        }
        fun module(repository: Path) = repository.resolve("infra/key-management")
        fun classDirs(repository: Path, vararg offenders: String) =
            (exemptClasses + offenders).map { CompiledOutput(repository.resolve("$it/build/classes/main"), repository.resolve(it), true) }
        fun <T> refused(expect: String, repository: Path, call: () -> T) {
            val failure = runCatching(call).exceptionOrNull()
            check(failure is IllegalStateException && failure.message?.contains(expect) == true) {
                "expected a refusal containing '$expect' for $repository, got $failure"
            }
        }
        val reference = "val b: bg.openwallet.infra.keys.TypedKeyBroker? = null"
        val referenced = "CAFEBABE\u0000$MATERIAL_CLASS\u0000"
        val clean = "CAFEBABE\u0000clean\u0000"
        assertGuardForModule(module(tree("control")))
        for (area in registeredAreas) {
            val id = "OFFENDER-${area.uppercase()}"
            val source = tree("source-$area", area, reference)
            refused("unmigrated main-source key material reference in $id", source) { assertGuardForModule(module(source)) }
            assertGuardForModule(module(tree("clean-$area", area)))
            val compiled = tree("class-$area", area, classes = referenced)
            refused("unmigrated main-class key material reference in $id", compiled) {
                assertNoCompiledBrokerReference(classDirs(compiled, "$area/offender"))
            }
            assertNoCompiledBrokerReference(classDirs(tree("clean-class-$area", area, classes = clean), "$area/offender"))
        }
        // A scan that read nothing proved nothing: only exempt components, no directory at all, a task that wrote nothing.
        val exemptOnly = tree("exempt-only")
        refused("proved nothing", exemptOnly) { assertNoCompiledBrokerReference(classDirs(exemptOnly)) }
        refused("proved nothing", exemptOnly) { assertNoCompiledBrokerReference(emptyList()) }
        refused("proved nothing", exemptOnly) {
            assertNoCompiledBrokerReference(listOf(CompiledOutput(exemptOnly.resolve("services/offender/build/classes/main"), exemptOnly.resolve("services/offender"), false)))
        }
        // A Gradle project nested below a registered component is judged as that component, in both halves.
        val nested = tree("nested", "services")
        write(nested.resolve("services/offender/nested/build/classes/main/Y.class"), referenced)
        refused("unmigrated main-class key material reference in OFFENDER-SERVICES", nested) {
            assertNoCompiledBrokerReference(classDirs(nested, "services/offender/nested"))
        }
        for (area in registeredAreas) {
            val id = "OFFENDER-${area.uppercase()}"
            val nestedSource = tree("nested-source-$area", area)
            write(nestedSource.resolve("$area/offender/nested/src/main/kotlin/X.kt"), reference)
            refused("unmigrated main-source key material reference in $id", nestedSource) { assertGuardForModule(module(nestedSource)) }
        }
        // A package named build below src/main is source, at the top and nested; a task that ran must have written classes, a skipped one may not.
        for (area in registeredAreas) {
            val id = "OFFENDER-${area.uppercase()}"
            val topBuild = tree("build-package-$area", area)
            write(topBuild.resolve("$area/offender/src/main/kotlin/bg/build/X.kt"), reference)
            refused("unmigrated main-source key material reference in $id", topBuild) { assertGuardForModule(module(topBuild)) }
            val nestedBuild = tree("nested-build-package-$area", area)
            write(nestedBuild.resolve("$area/offender/nested/src/main/kotlin/bg/build/X.kt"), reference)
            refused("unmigrated main-source key material reference in $id", nestedBuild) { assertGuardForModule(module(nestedBuild)) }
        }
        val ranEmpty = tree("ran-empty", "services")
        refused("ran but wrote no class", ranEmpty) {
            assertNoCompiledBrokerReference(classDirs(ranEmpty, "services/offender") + CompiledOutput(ranEmpty.resolve("services/offender/build/classes/main"), ranEmpty.resolve("services/offender"), true))
        }
        val skippedEmpty = tree("skipped-empty", "services", classes = clean)
        assertNoCompiledBrokerReference(classDirs(skippedEmpty, "services/offender") + CompiledOutput(skippedEmpty.resolve("services/offender/nothing/build/classes/main"), skippedEmpty.resolve("services/offender"), false))
        // The sealed lane: each project directory only links its entries into the read-only source tree and builds beside them.
        fun mirror(real: Path, name: String): Path {
            val mirror = work.resolve(name)
            val projects = Files.walk(real).use { p ->
                p.filter { it.fileName.toString() == "build.gradle.kts" }.map { it.parent }.toList() }
            // Every project root first, then the links, as the entrypoint does: a nested project keeps its own writable directory.
            for (project in projects) Files.createDirectories(mirror.resolve(real.relativize(project)))
            for (project in projects) {
                val target = mirror.resolve(real.relativize(project))
                Files.list(project).use { entries ->
                    entries.forEach { entry ->
                        val link = target.resolve(entry.fileName)
                        if (!Files.exists(link, LinkOption.NOFOLLOW_LINKS)) Files.createSymbolicLink(link, entry)
                    }
                }
            }
            return mirror
        }
        val laneSource = tree("lane-source", "services", reference)
        val laneSourceMirror = mirror(laneSource, "lane-source-mirror")
        check(repositoryOf(module(laneSourceMirror)) == laneSource.toRealPath()) { "the mirror did not resolve to the real tree" }
        refused("unmigrated main-source key material reference in OFFENDER-SERVICES", laneSourceMirror) {
            assertGuardForModule(module(laneSourceMirror))
        }
        val laneCleanReal = tree("lane-clean", "services")
        val laneClean = mirror(laneCleanReal, "lane-clean-mirror")
        assertGuardForModule(module(laneClean))
        write(laneClean.resolve("services/offender/build/classes/main/X.class"), referenced)
        refused("unmigrated main-class key material reference in OFFENDER-SERVICES", laneClean) {
            assertNoCompiledBrokerReference(listOf(CompiledOutput(laneClean.resolve("services/offender/build/classes/main"), laneCleanReal.resolve("services/offender"), true)))
        }
        // A Gradle project below a registered component that is NOT itself a Gradle project: its mirror has no COMPONENT.yaml above it.
        val laneNestedReal = tree("lane-nested", "apps")
        Files.delete(laneNestedReal.resolve("apps/offender/build.gradle.kts"))
        write(laneNestedReal.resolve("apps/offender/android/build.gradle.kts"), "plugins { base }\n")
        val laneNested = mirror(laneNestedReal, "lane-nested-mirror")
        write(laneNested.resolve("apps/offender/android/build/classes/main/Z.class"), referenced)
        refused("unmigrated main-class key material reference in OFFENDER-APPS", laneNested) {
            assertNoCompiledBrokerReference(listOf(CompiledOutput(laneNested.resolve("apps/offender/android/build/classes/main"), laneNestedReal.resolve("apps/offender/android"), true)))
        }
    } finally {
        work.toFile().deleteRecursively()
    }
}
