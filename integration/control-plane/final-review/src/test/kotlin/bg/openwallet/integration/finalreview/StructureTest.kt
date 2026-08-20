package bg.openwallet.integration.finalreview

import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import java.util.IdentityHashMap

internal val moduleSourceRoot: Path =
    Canon.root.resolve("integration/control-plane/final-review/src/main/kotlin/bg/openwallet/integration/finalreview")

internal val testSourceRoot: Path =
    Canon.root.resolve("integration/control-plane/final-review/src/test/kotlin/bg/openwallet/integration/finalreview")

private const val MODULE_PACKAGE = "bg.openwallet.integration.finalreview."

private fun kotlinSources(root: Path): List<Path> =
    Files.list(root).use { paths -> paths.filter { it.toString().endsWith(".kt") }.sorted().toList() }

/** Strips line and block comments so a doc sentence cannot satisfy a code scan. */
private fun code(path: Path): String =
    Files.readString(path)
        .replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), " ")
        .lines()
        .joinToString("\n") { line -> line.substringBefore("//") }

/**
 * Every class file emitted for this module, loaded without initialising it.
 *
 * Source spelling is deliberately absent from this discovery path. Kotlin may
 * put `class`, its name and `private constructor` on three separate lines, and
 * that legal reformat used to make a type disappear from the completeness
 * check. A class that the compiler emitted cannot disappear because its source
 * was wrapped differently.
 */
private fun moduleRuntimeClasses(): List<Class<*>> {
    val classesRoot = Path.of(JsonValue::class.java.protectionDomain.codeSource.location.toURI())
    val packageRoot = classesRoot.resolve(MODULE_PACKAGE.removeSuffix(".").replace('.', '/'))
    val loader = JsonValue::class.java.classLoader
    return Files.walk(packageRoot).use { paths ->
        paths.filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
            .sorted()
            .map { path ->
                val binaryName = classesRoot.relativize(path).toString()
                    .removeSuffix(".class")
                    .replace('\\', '.')
                    .replace('/', '.')
                Class.forName(binaryName, false, loader)
            }
            .toList()
    }
}

/** Real Kotlin type declarations, excluding file facades and compiler helpers. */
private fun moduleTypes(): List<Class<*>> = moduleRuntimeClasses().filter { type ->
    type.getAnnotation(Metadata::class.java)?.kind == 1
}

/** A top-level concrete value type has an instance that the value walk must see. */
private fun concreteTopLevelTypes(): List<Class<*>> = moduleTypes().filter { type ->
    type.enclosingClass == null && !type.isInterface && !Modifier.isAbstract(type.modifiers)
}

private class NoClaimConstructorJustification(
    val type: Class<*>,
    val exactPublicMethods: Set<String>,
)

/**
 * The exact public value API earned by each public-constructor type.
 *
 * These types represent JSON values, an error value, a refusal, or the private
 * nonce ledger. None may acquire an API that reports authorization. Exact
 * reflected API equality is stronger than looking for one spelling such as
 * `authorized`: adding `activationAuthorized(): Boolean`, or any other public
 * method or field, makes the constructor exemption fail by construction.
 */
private val noClaimConstructorJustifications = listOf(
    NoClaimConstructorJustification(
        JsonObject::class.java,
        setOf("equals", "getMembers", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        JsonArray::class.java,
        setOf("equals", "getValues", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        JsonString::class.java,
        setOf("component1", "copy", "equals", "getValue", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        JsonInteger::class.java,
        setOf("component1", "copy", "equals", "getValue", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        JsonBoolean::class.java,
        setOf("component1", "copy", "equals", "getValue", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        SchemaViolation::class.java,
        setOf("component1", "component2", "copy", "equals", "getInstancePath", "getSchemaPath", "hashCode", "toString"),
    ),
    NoClaimConstructorJustification(
        FinalReviewRejection::class.java,
        setOf("getDetail", "getReason"),
    ),
    NoClaimConstructorJustification(
        NonceLedger::class.java,
        setOf("consumeAtomically", "getConsumedCount"),
    ),
)

private fun checkedNoClaimConstructors(): Set<Class<*>> {
    val checked = LinkedHashSet<Class<*>>()
    noClaimConstructorJustifications.forEach { justification ->
        val type = justification.type
        val publicConstructors = type.declaredConstructors.filter {
            Modifier.isPublic(it.modifiers) && !it.isSynthetic
        }
        checkThat(
            publicConstructors.size == 1,
            "${type.simpleName} has ${publicConstructors.size} public constructors, expected exactly one value constructor",
        )
        val publicFields = type.declaredFields.filter {
            Modifier.isPublic(it.modifiers) && !it.isSynthetic
        }.map { it.name }.toSet()
        checkThat(
            publicFields.isEmpty(),
            "${type.simpleName} exposes public fields $publicFields, so its no-claim API is no longer exact",
        )
        val publicMethods = type.declaredMethods.filter {
            Modifier.isPublic(it.modifiers) && !it.isSynthetic && !it.isBridge
        }.map { it.name.substringBefore('$') }.toSet()
        checkThat(
            publicMethods == justification.exactPublicMethods,
            "${type.simpleName} public methods are $publicMethods; its no-claim value API is " +
                "${justification.exactPublicMethods}",
        )
        checked += type
    }
    checkThat(
        checked.size == noClaimConstructorJustifications.size,
        "only ${checked.size} of ${noClaimConstructorJustifications.size} no-claim constructors were justified",
    )
    return checked
}

/**
 * Criteria #1, #2 and #3: no runtime, no run scope, no `OPS-KEYS` use and no
 * write of a controlled derived canonical artefact.
 *
 * These are removed hazards, not guarded ones, and this test states the
 * removal in a form that fails: the module's whole import surface is pinned,
 * the build graph is checked to carry no project dependency, and the
 * constructs that could open a file, a socket, a process or a private key are
 * required to be absent from every main source, not only from the entry point.
 */
internal fun testStructuralIsolation() {
    val sources = kotlinSources(moduleSourceRoot)
    checkThat(sources.size >= 6, "expected the module's main sources, found ${sources.size}")

    val imports = sources.flatMap { path ->
        code(path).lines().filter { it.startsWith("import ") }.map { it.removePrefix("import ").trim() }
    }.toSortedSet()
    val expected = sortedSetOf(
        "java.nio.ByteBuffer",
        "java.nio.charset.CodingErrorAction",
        "java.security.KeyFactory",
        "java.security.MessageDigest",
        "java.security.PublicKey",
        "java.security.Signature",
        "java.security.spec.X509EncodedKeySpec",
        "java.time.Duration",
        "java.time.Instant",
        "java.time.format.DateTimeFormatter",
        "java.time.temporal.ChronoUnit",
        "java.util.Base64",
        "java.util.HexFormat",
    )
    checkThat(
        imports == expected,
        "the main import surface is $imports; it must be exactly $expected",
    )

    val prohibitedPrefixes = listOf("java.io.", "java.net.", "java.nio.file.", "javax.net.", "bg.openwallet.infra.")
    checkThat(
        imports.none { candidate -> prohibitedPrefixes.any { candidate.startsWith(it) } },
        "a main source imports an I/O, network or other-component package",
    )

    // Constructs that could write, connect, fork or import a private key.
    val prohibitedTokens = listOf(
        "Files.", "File(", "FileOutputStream", "OutputStream", "Writer(", "RandomAccessFile",
        "Socket", "HttpClient", "URL(", "URI(", "ProcessBuilder", "Runtime.getRuntime",
        "System.getenv", "System.getProperty", "System.currentTimeMillis", "Instant.now",
        "PrivateKey", "PKCS8EncodedKeySpec", "initSign", "KeyPairGenerator", "SecureRandom",
        "TypedKeyBroker", "KeyCatalogue", "WorkloadSvid",
    )
    val found = sources.flatMap { path ->
        val text = code(path)
        prohibitedTokens.filter { text.contains(it) }.map { "${path.fileName}:$it" }
    }
    checkThat(found.isEmpty(), "main sources contain prohibited constructs: $found")

    // Every type that carries a "cannot fabricate" claim must have a private
    // constructor AND no second factory that accepts already-computed field
    // values. An `internal constructor` or `internal companion object` is
    // exactly that second entry point: it is visible to every other main source
    // in this module and, through `-Xfriend-paths`, to the tests. This module
    // shipped five of them before this check existed, so the check is what
    // keeps the construction argument true rather than merely asserted.
    val allSource = sources.joinToString("\n") { code(it) }
    checkThat(
        !allSource.contains("internal constructor"),
        "a main source declares an internal constructor, bypassing its own validation",
    )
    checkThat(
        !allSource.contains("internal companion object"),
        "a main source declares an internal companion object, bypassing its own validation",
    )
    // No named nested type. This is derived from compiler output too: a nested
    // declaration has a JVM declaring class regardless of line wrapping. The
    // compiler-generated Companion and synthetic/anonymous helpers are not
    // source-level constructible declarations.
    val runtimeTypes = moduleTypes()
    val nested = runtimeTypes.filter { type ->
        type.enclosingClass != null && type.simpleName != "Companion" &&
            !type.isSynthetic && !type.isAnonymousClass
    }.map { it.name }
    checkThat(
        nested.isEmpty(),
        "the compiled module contains named nested types, which are prohibited: $nested",
    )
    val topLevelTypes = runtimeTypes.filter { it.enclosingClass == null }
    val concreteTypes = concreteTopLevelTypes()
    checkThat(topLevelTypes.size >= 30, "compiled discovery found only ${topLevelTypes.size} top-level types")
    val publiclyConstructible = concreteTypes.filter { type ->
        type.declaredConstructors.any { Modifier.isPublic(it.modifiers) && !it.isSynthetic }
    }.toSet()
    // Types with no verification claim: the JSON value model, whose members are
    // frozen at construction by [testNoRetainedMutableState] rather than
    // withheld; the refusal exception; and the nonce ledger, which starts empty
    // and owns everything it holds. `ActivationTimeline` is deliberately absent:
    // it used to be exempted "because its `init` block is itself the
    // validation", which was false — validating in `init` binds nothing about
    // later state — so it now has a private constructor like every other type
    // whose acceptance means something.
    val withoutTrustClaim = checkedNoClaimConstructors()
    checkThat(
        publiclyConstructible == withoutTrustClaim,
        "publicly constructible types are ${publiclyConstructible.map { it.simpleName }.sorted()}; " +
            "the machine-justified no-claim types are ${withoutTrustClaim.map { it.simpleName }.sorted()}",
    )
    checkThat(
        concreteTypes.map { it.simpleName }.containsAll(
            listOf(
                "FinalReviewerTrustSet", "ReviewerRow", "FinalReviewRequest",
                "KeyholderChallengeProof", "ActivatedRunContext", "VerifiedVerdict",
                "FinalReviewAcceptance", "ActivationTimeline", "PreactivationTransaction",
            ),
        ),
        "a result type disappeared from compiled discovery: ${concreteTypes.map { it.simpleName }}",
    )

    // The build graph carries no project dependency, so `:ops-keys` and
    // `:ops-evidence` are absent from the compile classpath by construction.
    val buildFile = Files.readString(Canon.root.resolve("integration/control-plane/final-review/build.gradle.kts"))
    checkThat(
        !buildFile.contains("evaluationDependsOn") && !buildFile.contains("project(\":"),
        "the module build file declares a project dependency",
    )
    checkThat(
        buildFile.contains("-classpath\", kotlinRuntime.asPath"),
        "the main compile classpath is no longer exactly the Kotlin runtime",
    )

    // BGOW-001.23 proved nothing under a component directory reaches the sealed
    // build without an include line, so the registration is itself a property.
    val settings = Files.readString(Canon.root.resolve("settings.gradle.kts"))
    checkThat(
        settings.contains("include(\":final-review\")"),
        "settings.gradle.kts does not include :final-review",
    )
    checkThat(
        settings.contains("project(\":final-review\").projectDir = file(\"integration/control-plane/final-review\")"),
        "settings.gradle.kts does not map :final-review to integration/control-plane/final-review",
    )
    println(
        "PROOF isolation sources=${sources.size} imports=${imports.size} " +
            "prohibited_found=${found.size} declarations=${topLevelTypes.size} " +
            "nested_declarations=${nested.size} " +
            "concrete=${concreteTypes.size} public_constructors=${publiclyConstructible.size} " +
            "no_claim_justified=${withoutTrustClaim.size} " +
            "project_dependencies=${Regex("project\\(\":").findAll(buildFile).count()} " +
            "registered=${settings.contains("include(\":final-review\")")}",
    )
}

// -- the retained-mutable-reference property --------------------------------

/**
 * Collection implementations that are *detached*, not merely read-only.
 *
 * The distinction is the whole strength of this control, and the earlier
 * version of it did not make the distinction. It accepted any
 * `java.util.Collections$Unmodifiable*`, which is what
 * `Collections.unmodifiableMap(callerMap)` returns — a live view whose contents
 * change whenever the caller changes the map behind it. Attempt 3's reviewer
 * replaced `JsonObject.members` with exactly that and the whole suite stayed
 * green reporting `violations=0`.
 *
 * `java.util.ImmutableCollections` instances are the results of `List.copyOf`,
 * `Set.copyOf` and `Map.copyOf`, which always copy. So the type of the value
 * alone settles the question, and the walk never has to trust that the source
 * line which produced the value still contains an `ArrayList(...)`. That is why
 * the freezing helpers use `copyOf` rather than an unmodifiable wrapper: it is
 * what makes them checkable rather than merely careful.
 *
 * `testNoRetainedMutableState` asserts both directions of this rule directly,
 * so the rule itself has a negative case rather than only a positive one.
 */
private val immutableCollectionPrefixes = listOf(
    "java.util.ImmutableCollections$",
)

private fun isImmutableCollection(name: String): Boolean =
    immutableCollectionPrefixes.any { name.startsWith(it) }

/** Exact immutable JDK/Kotlin leaves the module is permitted to retain. */
private val immutableScalarTypes = setOf(
    String::class.java,
    Byte::class.javaObjectType,
    Short::class.javaObjectType,
    Int::class.javaObjectType,
    Long::class.javaObjectType,
    Float::class.javaObjectType,
    Double::class.javaObjectType,
    Boolean::class.javaObjectType,
    Char::class.javaObjectType,
)

/**
 * Opaque foreign values are an allowance too, so it is exact rather than "any
 * non-module object". Every listed implementation is immutable for the life of
 * the object that retains it. A mutable foreign value such as `java.util.Date`
 * is exercised as the negative case in [testNoRetainedMutableState].
 */
private val immutableExternalLeafTypes = setOf(
    "java.time.Duration",
    "java.time.Instant",
    "java.util.Base64\$Decoder",
    "java.util.Base64\$Encoder",
    "java.util.HexFormat",
    "kotlin.text.Regex",
    "sun.security.ec.ed.EdDSAPublicKeyImpl",
)

/**
 * A field whose mutation is the point rather than the hazard, together with
 * the construction site the control must prove rather than trust.
 *
 * `NonceLedger` is the one type that must accumulate state. Both fields start
 * as an empty container this module creates, so no caller ever holds the other
 * end of them, and both are private with no accessor. Merely naming those facts
 * here earns no exemption: [checkedOwnedMutableFields] verifies each one by
 * constructing two owners, inspecting and invoking their actual fields and
 * methods, and returns only the names that passed every justification.
 */
private class OwnedMutableFieldJustification(
    val sourceProperty: String,
    val owner: Class<*>,
    val fieldName: String,
    val concreteType: Class<*>,
)

private val ownedMutableFieldJustifications = listOf(
    OwnedMutableFieldJustification(
        "ChallengeProof.kt:consumedNonces",
        NonceLedger::class.java,
        "consumedNonces",
        LinkedHashSet::class.java,
    ),
    OwnedMutableFieldJustification(
        "ChallengeProof.kt:consumedSlots",
        NonceLedger::class.java,
        "consumedSlots",
        LinkedHashSet::class.java,
    ),
)

/** The only synthetic fields skipped by the walk: Kotlin's exact enum caches. */
private fun isCompilerEnumCache(owner: Class<*>, field: java.lang.reflect.Field): Boolean =
    owner.isEnum && field.isSynthetic && Modifier.isStatic(field.modifiers) && Modifier.isFinal(field.modifiers) &&
        when (field.name) {
            "\$VALUES" -> field.type.isArray && field.type.componentType == owner
            "\$ENTRIES" -> field.type.name == "kotlin.enums.EnumEntries"
            else -> false
        }

/**
 * Earns every owned-mutable-field exemption by execution.
 *
 * For each field this proves all four facts required by the task:
 *
 * 1. the backing field is private and final;
 * 2. no accessor or other method can return a reference to it;
 * 3. no other field in either fresh owner aliases it; and
 * 4. the only owner construction is argument-free, creates a fresh exact
 *    empty container per owner and therefore cannot retain caller state.
 */
private fun checkedOwnedMutableFields(): Set<String> {
    val checked = LinkedHashSet<String>()
    ownedMutableFieldJustifications.forEach { justification ->
        val owner = justification.owner
        val qualifiedName = "${owner.simpleName}.${justification.fieldName}"
        val constructors = owner.declaredConstructors.toList()
        checkThat(
            constructors.size == 1 && constructors.single().parameterCount == 0,
            "$qualifiedName is not owned by one argument-free module construction: " +
                constructors.map { it.parameterTypes.toList() },
        )
        val constructor = constructors.single()
        constructor.isAccessible = true
        val firstOwner = constructor.newInstance()
        val secondOwner = constructor.newInstance()
        val field = owner.getDeclaredField(justification.fieldName)
        checkThat(
            Modifier.isPrivate(field.modifiers) && Modifier.isFinal(field.modifiers),
            "$qualifiedName must be a private final field, modifiers=${field.modifiers}",
        )
        checkThat(
            field.type == justification.concreteType,
            "$qualifiedName is ${field.type.name}, expected exact ${justification.concreteType.name}",
        )
        field.isAccessible = true
        val firstValue = field.get(firstOwner)
        val secondValue = field.get(secondOwner)
        checkThat(
            firstValue is Collection<*> && firstValue.isEmpty() &&
                secondValue is Collection<*> && secondValue.isEmpty(),
            "$qualifiedName is not empty in two fresh owners",
        )
        checkThat(
            firstValue !== secondValue,
            "$qualifiedName is shared between fresh owners instead of module-constructed per owner",
        )

        val aliasedFields = owner.declaredFields.filterNot { it.isSynthetic }.filter { other ->
            other.isAccessible = true
            val firstOther = other.get(if (Modifier.isStatic(other.modifiers)) null else firstOwner)
            val secondOther = other.get(if (Modifier.isStatic(other.modifiers)) null else secondOwner)
            other.name != field.name &&
                (firstOther === firstValue || firstOther === secondValue ||
                    secondOther === firstValue || secondOther === secondValue)
        }.map { it.name }
        checkThat(
            aliasedFields.isEmpty(),
            "$qualifiedName is also held by fields $aliasedFields",
        )

        // A method with a non-scalar return type could expose this field now or
        // after a later edit. For the zero-argument scalar observations that do
        // exist, invoke them as well so the justification is about live values,
        // not only signatures.
        val referenceReturningMethods = owner.declaredMethods.filterNot { Modifier.isStatic(it.modifiers) }
            .filter { method ->
                val result = method.returnType
                result != Void.TYPE && !result.isPrimitive && result != String::class.java && !result.isEnum
            }
            .map { it.name }
        checkThat(
            referenceReturningMethods.isEmpty(),
            "$qualifiedName has methods that can expose a reference: $referenceReturningMethods",
        )
        val returned = owner.declaredMethods.filterNot { Modifier.isStatic(it.modifiers) }
            .filter { it.parameterCount == 0 && it.returnType != Void.TYPE }
            .map { method ->
                method.isAccessible = true
                method.name to method.invoke(firstOwner)
            }
        checkThat(
            returned.none { (_, value) -> value === firstValue || value === secondValue },
            "$qualifiedName is returned by an accessor: ${returned.map { it.first }}",
        )
        checked += qualifiedName
    }
    checkThat(
        checked.size == ownedMutableFieldJustifications.size,
        "only ${checked.size} of ${ownedMutableFieldJustifications.size} mutable-field justifications passed",
    )
    println(
        "PROOF owned mutable fields=$checked private_final=${checked.size} " +
            "reference_accessors=0 aliases=0 module_constructed=${checked.size}",
    )
    return checked
}

private class Walker(private val ownedMutableFields: Set<String>) {
    val visited: MutableSet<Any> = Collections.newSetFromMap(IdentityHashMap())
    val walkedClasses: MutableSet<String> = LinkedHashSet()
    val violations: MutableList<String> = mutableListOf()
    val externalLeaves: MutableSet<String> = LinkedHashSet()
    var fields: Int = 0
    var collections: Int = 0
    val compilerEnumCaches: MutableSet<String> = LinkedHashSet()

    fun walk(value: Any?, path: String) {
        if (value == null) return
        val type = value.javaClass
        if (type in immutableScalarTypes) return
        if (!visited.add(value)) return
        if (value is Map<*, *>) {
            collections++
            if (!isImmutableCollection(type.name)) violations += "$path is a live ${type.name}"
            value.forEach { (key, item) ->
                walk(key, "$path{key}")
                walk(item, "$path[$key]")
            }
            return
        }
        if (value is Collection<*>) {
            collections++
            if (!isImmutableCollection(type.name)) violations += "$path is a live ${type.name}"
            value.forEachIndexed { index, item -> walk(item, "$path[$index]") }
            return
        }
        if (type.isArray) {
            violations += "$path is an array (${type.name}), which has no immutable form"
            return
        }
        if (!type.name.startsWith(MODULE_PACKAGE)) {
            externalLeaves += type.name
            if (type.name !in immutableExternalLeafTypes) {
                violations += "$path is an unproved opaque external ${type.name}"
            }
            return
        }
        // Nested names are deliberately not credited to their outer type: a
        // companion object is not an instance of the class that declares it, and
        // counting it as one would let the completeness check below pass for a
        // type no fixture ever builds.
        if (type.enclosingClass == null) walkedClasses += type.name.removePrefix(MODULE_PACKAGE)
        walkFields(type, value, type.simpleName)
    }

    fun walkFields(type: Class<*>, instance: Any?, owner: String) {
        type.declaredFields.forEach { field ->
            if (isCompilerEnumCache(type, field)) {
                compilerEnumCaches += "${type.name}.${field.name}"
                return@forEach
            }
            val isStatic = Modifier.isStatic(field.modifiers)
            if (instance == null && !isStatic) return@forEach
            if ("$owner.${field.name}" in ownedMutableFields) return@forEach
            field.isAccessible = true
            fields++
            walk(field.get(if (isStatic) null else instance), "$owner.${field.name}")
        }
    }
}

/**
 * Criterion #1, #2 and #3: nothing this module validated can be changed
 * afterwards through a reference the caller still holds.
 *
 * Kotlin's `List`, `Set` and `Map` are read-only *views*. A factory that
 * validates a caller's `MutableList` and then stores that same reference has
 * validated nothing: the caller can swap the contents afterwards. This module
 * shipped that defect in `PreactivationTransaction`, `ActivationTimeline` and
 * `ReviewerPublicKey`, and the structural check of the day walked straight past
 * it because it matched the *strings* `internal constructor` and `internal
 * companion object` — the mechanism of the previous escape, not the property.
 *
 * This check is the property instead, in two independent forms:
 *
 * 1. A reflective deep walk of every field of every live object the module can
 *    produce, plus every static field of every type it declares. It reads
 *    values, not syntax, so a new type that retains a mutable collection fails
 *    here whether it arrived as a `class`, a `data class`, an `object` or an
 *    `enum class`.
 * 2. A source rule that no property may be array-typed at all, and that every
 *    container-typed property is initialised by one of the three freezing
 *    helpers. This catches a retained reference in a type the walk cannot
 *    reach.
 */
internal fun testNoRetainedMutableState() {
    val checkedOwnedMutableFields = checkedOwnedMutableFields()

    // The helpers themselves: a copy, not a view, and not the caller's instance.
    val mutableList = mutableListOf("a")
    val frozenL = frozenList(mutableList)
    mutableList += "b"
    val mutableSet = mutableSetOf("a")
    val frozenS = frozenSet(mutableSet)
    mutableSet += "b"
    val mutableMap = mutableMapOf("a" to "1")
    val frozenM = frozenMap(mutableMap)
    mutableMap["b"] = "2"
    checkThat(frozenL == listOf("a"), "frozenList aliases its source: $frozenL")
    checkThat(frozenS == setOf("a"), "frozenSet aliases its source: $frozenS")
    checkThat(frozenM == mapOf("a" to "1"), "frozenMap aliases its source: $frozenM")
    checkThat(
        isImmutableCollection(frozenL.javaClass.name) &&
            isImmutableCollection(frozenS.javaClass.name) &&
            isImmutableCollection(frozenM.javaClass.name),
        "a freezing helper returned a mutable implementation: " +
            "${frozenL.javaClass.name}, ${frozenS.javaClass.name}, ${frozenM.javaClass.name}",
    )

    // The negative case for the rule itself. `Collections.unmodifiableMap` is
    // read-only through the wrapper and yet fully live: the caller's later
    // writes show through it. This is the wrapper the previous version of this
    // walk accepted as immutable, which is how a live view over a caller's map
    // reached `JsonObject.members` with the whole suite still green. A control
    // that cannot tell these two apart is not a control, so it is required to
    // tell them apart here.
    val callerMap = mutableMapOf("a" to "1")
    val liveView = Collections.unmodifiableMap(callerMap)
    val callerList = mutableListOf("a")
    val liveListView = Collections.unmodifiableList(callerList)
    val callerSet = mutableSetOf("a")
    val liveSetView = Collections.unmodifiableSet(callerSet)
    callerMap["b"] = "2"
    callerList += "b"
    callerSet += "b"
    checkThat(
        liveView == callerMap && liveListView == callerList && liveSetView == callerSet,
        "an unmodifiable wrapper stopped tracking its source, so this negative case proves nothing: " +
            "$liveView $liveListView $liveSetView",
    )
    checkThat(
        !isImmutableCollection(liveView.javaClass.name) &&
            !isImmutableCollection(liveListView.javaClass.name) &&
            !isImmutableCollection(liveSetView.javaClass.name),
        "the walk accepts a live unmodifiable view as detached: " +
            "${liveView.javaClass.name}, ${liveListView.javaClass.name}, ${liveSetView.javaClass.name}",
    )
    val foreignLeafProbe = Walker(emptySet())
    foreignLeafProbe.walk(java.util.Date(0), "mutable-foreign-control")
    checkThat(
        foreignLeafProbe.violations.singleOrNull()?.contains("java.util.Date") == true,
        "the opaque-external allowance accepted a mutable java.util.Date: ${foreignLeafProbe.violations}",
    )

    // Every live object this module can produce, walked field by field.
    val trustSet = Fixture.trustSet()
    val horizon = Fixture.horizon()
    val proofs = Fixture.verifiedProofs(trustSet)
    val ledger = NonceLedger()
    val transaction = PreactivationTransaction.of(trustSet, horizon, proofs)
    val context = transaction.activate(ledger, Fixture.timeline(), horizon)
    val requestBytes = Fixture.requestBytes(trustSet)
    val request = FinalReviewRequest.accept(requestBytes, Fixture.requestSchema(), trustSet, horizon)
    val acceptance = FinalReviewVerdicts.accept(
        Fixture.passingEnvelopes(request),
        Fixture.verdictSchema(),
        request,
        trustSet,
        Fixture.FINAL_CANDIDATE,
    )
    val schema = JsonSchema.parse(Fixture.trustSetSchema())
    val declaredTypes = moduleTypes().filter { it.enclosingClass == null }
    val compilerDiscoverableRoots = concreteTopLevelTypes().flatMap { type ->
        when {
            type.isEnum -> type.enumConstants.toList()
            else -> type.declaredFields.singleOrNull { field ->
                field.name == "INSTANCE" && Modifier.isStatic(field.modifiers) && field.type == type
            }?.let { instanceField ->
                instanceField.isAccessible = true
                listOf(instanceField.get(null))
            }.orEmpty()
        }
    }
    val roots = listOf<Any>(
        trustSet,
        horizon,
        Fixture.runKeyRegister(),
        proofs.first(),
        transaction,
        context,
        ledger,
        Fixture.timeline(),
        request,
        acceptance,
        schema,
        schema.validate(JsonString("not an object")).first(),
        FinalReviewRejection(FinalReviewRejectionReason.NOT_EXACT_JCS, "walk seed"),
        StrictJson.parse(Fixture.trustSetSchema()),
        StrictJson::class.java.getDeclaredConstructor(String::class.java).also { it.isAccessible = true }
            .newInstance("{}"),
        FinalReviewInputs.finalSummaryBindings(acceptance),
        FinalReviewVerdicts.current(
            Fixture.passingEnvelopes(request),
            Fixture.verdictSchema(),
            request,
            trustSet,
            Fixture.FINAL_CANDIDATE,
        ),
    ) + compilerDiscoverableRoots
    val walker = Walker(checkedOwnedMutableFields)
    roots.forEachIndexed { index, root -> walker.walk(root, "root$index:${root.javaClass.simpleName}") }

    // Static state of every declared type, including the types no fixture can
    // instantiate: a shared mutable constant is the same hazard as a retained
    // constructor argument.
    declaredTypes.forEach { type ->
        walker.walkFields(type, null, type.simpleName)
    }
    checkThat(
        walker.violations.isEmpty(),
        "these references can be mutated after the value they belong to was validated: ${walker.violations}",
    )
    checkThat(
        walker.externalLeaves == immutableExternalLeafTypes,
        "opaque external leaves are ${walker.externalLeaves}; the exact immutable allowance is " +
            "$immutableExternalLeafTypes",
    )
    checkThat(walker.collections >= 20, "the walk inspected only ${walker.collections} collections")

    // A type the walk never reaches proves nothing. Even the private transient
    // StrictJson parser is constructed reflectively above, so this check has no
    // name-based reachability exemption at all.
    val constructible = concreteTopLevelTypes().map { it.simpleName }.toSet()
    checkThat(
        constructible - walker.walkedClasses == emptySet<String>(),
        "the walk did not reach ${constructible - walker.walkedClasses}; no reachability exemption is permitted",
    )

    // The source rule independently checks declarations, including any future
    // property added before a fixture is taught how to construct its owner.
    val containerTypes = setOf(
        "List", "Set", "Map", "Collection", "Iterable", "Sequence",
        "MutableList", "MutableSet", "MutableMap",
        "LinkedHashMap", "LinkedHashSet", "ArrayList", "HashMap", "HashSet",
    )
    val arrayTypes = setOf(
        "Array", "ByteArray", "CharArray", "IntArray", "LongArray",
        "ShortArray", "FloatArray", "DoubleArray", "BooleanArray",
    )
    val approvedInitialisers = listOf("frozenList(", "frozenSet(", "frozenMap(")
    val ownedEmptyInitialisers = setOf(
        "LinkedHashSet()", "LinkedHashMap()", "mutableListOf()", "mutableSetOf()", "mutableMapOf()",
    )
    val properties = kotlinSources(moduleSourceRoot).flatMap { path ->
        Regex("""\b(val|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_.]*)([^\n]*)""")
            .findAll(code(path))
            .map { Triple("${path.fileName}:${it.groupValues[2]}", it.groupValues[3], it.groupValues[4]) }
            .toList()
    }
    val checkedOwnedSourceProperties = checkedOwnedMutableFields.map { checked ->
        ownedMutableFieldJustifications.single { justification ->
            "${justification.owner.simpleName}.${justification.fieldName}" == checked
        }.sourceProperty
    }.toSet()
    val arrayProperties = properties.filter { it.second in arrayTypes }.map { it.first }
    checkThat(
        arrayProperties.isEmpty(),
        "an array has no immutable form, so no property may be one: $arrayProperties",
    )
    val unfrozen = properties.filter { it.second in containerTypes }.filterNot { (property, _, rest) ->
        val initialiser = rest.substringAfter("=", "").trim()
        approvedInitialisers.any { initialiser.startsWith(it) } ||
            (initialiser in ownedEmptyInitialisers && property in checkedOwnedSourceProperties)
    }.map { it.first }
    checkThat(
        unfrozen.isEmpty(),
        "these container properties are stored without a defensive snapshot: $unfrozen",
    )
    checkThat(
        properties.count { it.second in containerTypes } >= 14,
        "the property scan found only ${properties.count { it.second in containerTypes }} container properties",
    )
    println(
        "PROOF no retained mutable state fields=${walker.fields} collections=${walker.collections} " +
            "walked_classes=${walker.walkedClasses.size} violations=${walker.violations.size} " +
            "container_properties=${properties.count { it.second in containerTypes }} " +
            "array_properties=${arrayProperties.size} owned_mutable_justified=${checkedOwnedMutableFields.size} " +
            "external_leaves=${walker.externalLeaves.size} enum_caches=${walker.compilerEnumCaches.size} unreachable=0",
    )
}

/**
 * Criterion #2: the producer supplies inputs and writes no controlled derived
 * canonical artefact.
 *
 * The removal is that there is no write API at all, which
 * [testStructuralIsolation] pins. What this test adds is that the producer's
 * output is a value the module's own validator accepts, so "supplies inputs"
 * is real rather than nominal.
 */
internal fun testProducerSuppliesInputsOnly() {
    val trustSet = Fixture.trustSet()
    val bytes = Fixture.requestBytes(trustSet)
    val accepted = FinalReviewRequest.accept(bytes, Fixture.requestSchema(), trustSet, Fixture.horizon())
    checkThat(accepted.sha256 == sha256Hex(bytes), "the produced request digest is not its own octets")
    checkThat(
        Jcs.bytes(StrictJson.parse(bytes)).contentEquals(bytes),
        "the produced request is not exact RFC 8785 JCS",
    )

    // The produced challenge projection is byte-identical to the projection the
    // verifier recovers from a signed proof, so a keyholder signing the
    // producer's octets always verifies.
    val holder = Fixture.keyholders[2]
    val nonce = ByteArray(Canon.nonceOctets.toInt()) { (it + 11).toByte() }
    val produced = FinalReviewInputs.challengeProjectionBytes(
        trustSet,
        Fixture.horizon(),
        holder.scope,
        b64u(nonce),
        Fixture.challengeIssuedAt,
    )
    val signed = Jcs.bytes(Fixture.proofObject(holder, trustSet.sha256, nonce = nonce))
    val recovered = KeyholderChallengeVerifier.signedProjection(StrictJson.parse(signed) as JsonObject)
    checkThat(
        produced.contentEquals(recovered),
        "the produced projection differs from the projection the verifier signs over",
    )

    // Nothing appeared on disk: the module's whole output is these values.
    val before = Files.list(Canon.root.resolve("integration/control-plane/final-review")).use { it.sorted().toList() }
    FinalReviewInputs.finalSummaryBindings(
        FinalReviewVerdicts.accept(
            Fixture.passingEnvelopes(accepted),
            Fixture.verdictSchema(),
            accepted,
            trustSet,
            Fixture.FINAL_CANDIDATE,
        ),
    )
    val after = Files.list(Canon.root.resolve("integration/control-plane/final-review")).use { it.sorted().toList() }
    checkThat(before == after, "the module changed its own directory: ${after - before.toSet()}")
    println(
        "PROOF producer request_octets=${bytes.size} request_digest=${accepted.sha256.take(16)} " +
            "projection_octets=${produced.size} projection_matches_verifier=${produced.contentEquals(recovered)} " +
            "directory_entries=${after.size}",
    )
}
