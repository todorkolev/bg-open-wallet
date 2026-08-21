package bg.openwallet.integration.finalreview

import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

internal val moduleSourceRoot: Path =
    Canon.root.resolve("integration/control-plane/final-review/src/main/kotlin/bg/openwallet/integration/finalreview")

internal val testSourceRoot: Path =
    Canon.root.resolve("integration/control-plane/final-review/src/test/kotlin/bg/openwallet/integration/finalreview")

private const val MODULE_PACKAGE = "bg.openwallet.integration.finalreview."

private val mainClassesRoot: Path by lazy {
    Path.of(JsonValue::class.java.protectionDomain.codeSource.location.toURI())
}

private val emittedMain: ClassfileInventory by lazy {
    ClassfileInventory.read(mainClassesRoot)
}

private val testClassesRoot: Path by lazy {
    Path.of(ClassfileInventory::class.java.protectionDomain.codeSource.location.toURI())
}

private val emittedTest: ClassfileInventory by lazy {
    ClassfileInventory.read(testClassesRoot)
}

private fun listedPaths(root: Path): List<Path> {
    val paths = Files.list(root)
    val listed = paths.sorted().toList()
    paths.close()
    return listed
}

private fun kotlinSources(root: Path): List<Path> =
    listedPaths(root).filter { it.toString().endsWith(".kt") }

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
    val loader = JsonValue::class.java.classLoader
    return emittedMain.classNames.sorted().map { internalName ->
        Class.forName(internalName.replace('/', '.'), false, loader)
    }
}

/** Real Kotlin type declarations, excluding file facades and compiler helpers. */
private fun moduleTypes(): List<Class<*>> = moduleRuntimeClasses().filter { type ->
    type.getAnnotation(Metadata::class.java)?.kind == 1
}

/** Every top-level class whose emitted constructor defines a construction boundary. */
private fun constructionTypes(): List<Class<*>> = moduleTypes().filter { type ->
    type.enclosingClass == null && !type.isInterface
}

/** Every emitted non-type has one exact stateless compiler topology. */
private fun verifyKotlinMetadataClassification(runtimeClasses: List<Class<*>>) {
    val helpers = runtimeClasses.filter { type -> type.getAnnotation(Metadata::class.java)?.kind != 1 }
    fun isStaticFacade(type: Class<*>): Boolean =
        type.getAnnotation(Metadata::class.java) != null &&
            type.declaredFields.all { Modifier.isStatic(it.modifiers) } &&
            type.declaredConstructors.none { Modifier.isPublic(it.modifiers) && !it.isSynthetic }

    fun isExactInlinedJcsComparator(type: Class<*>): Boolean =
        type.name == "${MODULE_PACKAGE}Jcs\$appendValue\$\$inlined\$sortedBy\$1" &&
            Modifier.isFinal(type.modifiers) &&
            type.enclosingClass == Jcs::class.java &&
            type.superclass == Any::class.java &&
            type.interfaces.toList() == listOf(Comparator::class.java) &&
            type.declaredFields.isEmpty() &&
            type.declaredConstructors.singleOrNull()?.parameterCount == 0 &&
            type.declaredMethods.isNotEmpty() &&
            type.declaredMethods.all { it.name == "compare" }

    checkThat(
        helpers.all { type -> isStaticFacade(type) || isExactInlinedJcsComparator(type) },
        "Kotlin-metadata classification skipped a stateful or publicly constructible class: " +
            helpers.filter { type ->
                !isStaticFacade(type) && !isExactInlinedJcsComparator(type)
            }.map { it.name },
    )
}

private data class NestedClassfileClassification(
    val type: Class<*>,
    val anonymousObjectExpression: Boolean,
)

/**
 * Classifies one Kotlin nested type from its own classfile attributes.
 *
 * JVM `InnerClasses.inner_name` is absent for an anonymous class and present
 * for a named declaration. The input set is already restricted to Kotlin
 * metadata kind 1, so the conjunction identifies a Kotlin object expression
 * without consulting its compiler-generated binary name.
 */
private fun nestedClassfileClassification(type: Class<*>): NestedClassfileClassification {
    val internalName = type.name.replace('.', '/')
    val node = emittedMain.classes[internalName]
    checkThat(node != null, "Kotlin nested type $internalName is absent from the emitted inventory")
    val selfRows = node!!.innerClasses.filter { it.name == internalName }
    checkThat(
        selfRows.size == 1,
        "Kotlin nested type $internalName has ${selfRows.size} self rows in InnerClasses",
    )
    val anonymousByInnerName = selfRows.single().innerName == null
    checkThat(
        anonymousByInnerName == type.isAnonymousClass,
        "Kotlin nested type $internalName disagrees with its InnerClasses anonymous classification",
    )
    return NestedClassfileClassification(type, anonymousByInnerName)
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
        setOf("equals(Ljava/lang/Object;)Z", "getMembers()Ljava/util/Map;", "hashCode()I", "toString()Ljava/lang/String;"),
    ),
    NoClaimConstructorJustification(
        JsonArray::class.java,
        setOf("equals(Ljava/lang/Object;)Z", "getValues()Ljava/util/List;", "hashCode()I", "toString()Ljava/lang/String;"),
    ),
    NoClaimConstructorJustification(
        JsonString::class.java,
        setOf(
            "component1()Ljava/lang/String;",
            "copy(Ljava/lang/String;)Lbg/openwallet/integration/finalreview/JsonString;",
            "copy\$default(Lbg/openwallet/integration/finalreview/JsonString;Ljava/lang/String;ILjava/lang/Object;)" +
                "Lbg/openwallet/integration/finalreview/JsonString;",
            "equals(Ljava/lang/Object;)Z",
            "getValue()Ljava/lang/String;",
            "hashCode()I",
            "toString()Ljava/lang/String;",
        ),
    ),
    NoClaimConstructorJustification(
        JsonInteger::class.java,
        setOf(
            "component1()J",
            "copy(J)Lbg/openwallet/integration/finalreview/JsonInteger;",
            "copy\$default(Lbg/openwallet/integration/finalreview/JsonInteger;JILjava/lang/Object;)" +
                "Lbg/openwallet/integration/finalreview/JsonInteger;",
            "equals(Ljava/lang/Object;)Z",
            "getValue()J",
            "hashCode()I",
            "toString()Ljava/lang/String;",
        ),
    ),
    NoClaimConstructorJustification(
        JsonBoolean::class.java,
        setOf(
            "component1()Z",
            "copy(Z)Lbg/openwallet/integration/finalreview/JsonBoolean;",
            "copy\$default(Lbg/openwallet/integration/finalreview/JsonBoolean;ZILjava/lang/Object;)" +
                "Lbg/openwallet/integration/finalreview/JsonBoolean;",
            "equals(Ljava/lang/Object;)Z",
            "getValue()Z",
            "hashCode()I",
            "toString()Ljava/lang/String;",
        ),
    ),
    NoClaimConstructorJustification(
        SchemaViolation::class.java,
        setOf(
            "component1()Ljava/lang/String;",
            "component2()Ljava/lang/String;",
            "copy(Ljava/lang/String;Ljava/lang/String;)Lbg/openwallet/integration/finalreview/SchemaViolation;",
            "copy\$default(Lbg/openwallet/integration/finalreview/SchemaViolation;Ljava/lang/String;Ljava/lang/String;" +
                "ILjava/lang/Object;)Lbg/openwallet/integration/finalreview/SchemaViolation;",
            "equals(Ljava/lang/Object;)Z",
            "getInstancePath()Ljava/lang/String;",
            "getSchemaPath()Ljava/lang/String;",
            "hashCode()I",
            "toString()Ljava/lang/String;",
        ),
    ),
    NoClaimConstructorJustification(
        FinalReviewRejection::class.java,
        setOf(
            "getDetail()Ljava/lang/String;",
            "getReason()Lbg/openwallet/integration/finalreview/FinalReviewRejectionReason;",
        ),
    ),
    NoClaimConstructorJustification(
        NonceLedger::class.java,
        setOf(
            "consumeAtomically\$main(Ljava/lang/String;Ljava/lang/String;Ljava/util/List;)V",
            "getConsumedCount()I",
        ),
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
            Modifier.isPublic(it.modifiers)
        }.map { it.name }.toSet()
        checkThat(
            publicFields.isEmpty(),
            "${type.simpleName} exposes public fields $publicFields, so its no-claim API is no longer exact",
        )
        val publicMethods = type.declaredMethods.filter {
            Modifier.isPublic(it.modifiers)
        }.map { method ->
            method.name + java.lang.invoke.MethodType
                .methodType(method.returnType, method.parameterTypes.toList())
                .descriptorString()
        }.toSet()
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
 * Every private construction path, derived from constructor invocation
 * instructions in the emitted classfiles.
 *
 * A private top-level value has one compiler-visible method that invokes each
 * real constructor. That method may be a companion factory, an object/enum
 * initialiser or a private parser entry point; its name is irrelevant. Adding
 * `unchecked`, moving a factory or inventing another companion entry point adds
 * a second caller and fails this control without an inventory update.
 */
private fun verifyPrivateConstructorCallSites(constructionTypes: List<Class<*>>): Set<Class<*>> {
    val checked = LinkedHashSet<Class<*>>()
    constructionTypes.filter { type ->
        type.declaredConstructors.none { Modifier.isPublic(it.modifiers) && !it.isSynthetic }
    }.forEach { type ->
        val constructors = type.declaredConstructors.filterNot { it.isSynthetic }
        checkThat(constructors.isNotEmpty(), "${type.name} has no emitted real constructor")
        constructors.forEach { constructor ->
            checkThat(
                Modifier.isPrivate(constructor.modifiers),
                "${type.name} has a non-private non-value constructor: $constructor",
            )
            val descriptor = java.lang.invoke.MethodType
                .methodType(Void.TYPE, constructor.parameterTypes.toList())
                .descriptorString()
            val owner = type.name.replace('.', '/')
            fun entryMethods(targetDescriptor: String, visited: List<String> = emptyList()): List<EmittedMethod> {
                checkThat(targetDescriptor !in visited, "constructor delegation cycle in ${type.name}: $visited")
                return emittedMain.invocations.filter { invocation ->
                    invocation.owner == owner && invocation.name == "<init>" &&
                        invocation.descriptor == targetDescriptor
                }.flatMap { invocation ->
                    val caller = invocation.caller
                    if (caller.owner == owner && caller.name == "<init>") {
                        entryMethods(caller.descriptor, visited + targetDescriptor)
                    } else {
                        listOf(caller)
                    }
                }
            }
            val callers = entryMethods(descriptor)
            val expectedCallSites = if (type.isEnum) type.enumConstants.size else 1
            checkThat(
                callers.size == expectedCallSites && (!type.isEnum || callers.all { caller ->
                    caller.owner == owner && caller.name == "<clinit>"
                }),
                "${type.simpleName}$descriptor is invoked by $callers; expected $expectedCallSites exact " +
                    "construction instruction sites",
            )
        }
        checked += type
    }
    return checked
}

/** Every ignored synthetic constructor is only a compiler bridge to one real constructor. */
private fun verifySyntheticConstructorBridges(constructionTypes: List<Class<*>>): Int {
    var checked = 0
    constructionTypes.forEach { type ->
        val owner = type.name.replace('.', '/')
        type.declaredConstructors.filter { it.isSynthetic }.forEach { constructor ->
            val descriptor = java.lang.invoke.MethodType
                .methodType(Void.TYPE, constructor.parameterTypes.toList())
                .descriptorString()
            val caller = EmittedMethod(owner, "<init>", descriptor)
            val delegates = emittedMain.invocations.filter { invocation ->
                invocation.caller == caller && invocation.owner == owner && invocation.name == "<init>"
            }
            checkThat(
                constructor.parameterTypes.lastOrNull()?.name == "kotlin.jvm.internal.DefaultConstructorMarker" &&
                    delegates.size == 1 && type.declaredConstructors.any { real ->
                        !real.isSynthetic && java.lang.invoke.MethodType
                            .methodType(Void.TYPE, real.parameterTypes.toList())
                            .descriptorString() == delegates.single().descriptor
                    },
                "${type.name}$descriptor is not an exact Kotlin bridge to one real constructor: $delegates",
            )
            checked++
        }
    }
    return checked
}

private const val MODULE_INTERNAL_PREFIX = "bg/openwallet/integration/finalreview/"

private data class ApiAllowlistEvidence(
    val size: Int,
    val sha256: String,
)

/**
 * Pins the exact external API surface derived from all emitted main classfiles.
 * The checked rows retain types, method descriptors, field opcode/descriptors,
 * handles and dynamic bootstraps. There is no JDK denylist: a candidate API is
 * permitted only when its exact emitted row is already in the canonical file.
 */
private fun verifyMainApiAllowlist(): ApiAllowlistEvidence {
    val path = Canon.root.resolve(
        "integration/control-plane/final-review/src/test/resources/main-api-allowlist.txt",
    )
    val text = Files.readString(path)
    val expected = text.lines().dropLastWhile(String::isEmpty)
    checkThat(
        text.endsWith("\n") && expected.isNotEmpty() && expected.none(String::isBlank) &&
            expected == expected.distinct().sorted(),
        "main API allowlist is not canonical sorted unique newline-terminated text: $path",
    )
    val actual = emittedMain.externalApiAllowlist(MODULE_INTERNAL_PREFIX)
    val added = actual - expected.toSet()
    val removed = expected - actual.toSet()
    checkThat(
        actual == expected,
        "emitted main API surface is outside the canonical allowlist: " +
            "added=$added removed=$removed derived_allowlist=$actual",
    )
    checkThat(
        actual.all { row ->
            val owner = when {
                row.startsWith("TYPE ") -> row.removePrefix("TYPE ")
                row.startsWith("METHOD ") -> row.removePrefix("METHOD ").substringBefore('.')
                row.startsWith("FIELD ") -> row.substringAfter(' ').substringAfter(' ').substringBefore('.')
                row.startsWith("HANDLE ") -> row.substringAfter(' ').substringAfter(' ').substringBefore('.')
                row.startsWith("DYNAMIC ") -> row.substringAfter(" -> ").substringAfter(' ').substringBefore('.')
                else -> ""
            }
            owner.startsWith("java/") || owner.startsWith("javax/") || owner.startsWith("kotlin/")
        },
        "main API allowlist contains a non-JDK/non-Kotlin external row: $actual",
    )
    val digest = sha256Hex(text.toByteArray())
    println("PROOF main API allowlist size=${actual.size} sha256=$digest rows=$actual")
    return ApiAllowlistEvidence(actual.size, digest)
}

/**
 * Derives the main/test boundary from the code-source roots of one emitted
 * implementation class and one emitted control class. The inventories must be
 * disjoint and each anchor must occur only in its own output, so a configured
 * source-path assertion cannot relabel main bytecode as test bytecode.
 */
private data class IndirectBoundaryEvidence(
    val testInvocations: Int,
    val testDynamicSites: Int,
    val workingTestConstructs: Int,
)

private fun verifyIndirectCapabilityBoundary(): IndirectBoundaryEvidence {
    val mainAnchor = Type.getInternalName(JsonValue::class.java)
    val testAnchor = Type.getInternalName(ClassfileInventory::class.java)
    checkThat(
        mainClassesRoot != testClassesRoot &&
            mainAnchor in emittedMain.classNames && mainAnchor !in emittedTest.classNames &&
            testAnchor in emittedTest.classNames && testAnchor !in emittedMain.classNames &&
            emittedMain.classNames.intersect(emittedTest.classNames).isEmpty(),
        "emitted main/test outputs are not two disjoint code-source inventories: " +
            "main=$mainClassesRoot test=$testClassesRoot " +
            "overlap=${emittedMain.classNames.intersect(emittedTest.classNames)}",
    )

    val testIndirect = emittedTest.invocations.filter { invocation ->
        invocation.owner.startsWith("java/lang/reflect/") ||
            invocation.owner.startsWith("java/lang/invoke/") ||
            invocation.owner == "java/lang/Class" || invocation.owner == "javax/naming/InitialContext"
    }
    val testDynamic = emittedTest.dynamicSites
    checkThat(
        testIndirect.isNotEmpty() && testDynamic.isNotEmpty(),
        "the emitted test output no longer exercises its permitted indirect-capability boundary: " +
            "invocations=$testIndirect dynamic_sites=$testDynamic",
    )
    val working = exerciseTestIndirectCapabilities()
    val expected = setOf(
        "lambda-metafactory",
        "constant-bootstrap",
        "string-concat-factory",
        "method-handle-proxy",
        "var-handle-lookup",
        "bean-read-method",
        "jndi-provider-lookup",
        "harmless-number-format",
        "locale-number-format-provider",
        "charset-provider",
        "hidden-class",
        "direct-call-sites",
        "jdk-provider-factory",
        "inert-class-literal",
        "inert-runnable-object",
    )
    checkThat(working == expected, "working test indirect-capability fixtures are $working, expected $expected")
    return IndirectBoundaryEvidence(
        testIndirect.size,
        testDynamic.size,
        working.size,
    )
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
    checkThat(
        "bg/openwallet/integration/finalreview/JsonValue" in emittedMain.classNames,
        "the emitted inventory omitted its JsonValue anchor",
    )

    val apiAllowlist = verifyMainApiAllowlist()
    val indirectBoundary = verifyIndirectCapabilityBoundary()

    // Every type that carries a "cannot fabricate" claim must have a private
    // constructor AND no second factory that accepts already-computed field
    // values. An `internal constructor` or `internal companion object` is
    // exactly that second entry point: it is visible to every other main source
    // in this module and, through `-Xfriend-paths`, to the tests. This module
    // shipped five of them before this check existed, so the check is what
    // keeps the construction argument true rather than merely asserted.
    // No independently constructible named nested type. An anonymous Kotlin
    // object expression is derived from its null InnerClasses.inner_name; its
    // compiler-generated binary name is not consulted. A compiler companion
    // earns its classification from the complete singleton construction
    // topology: one private no-argument constructor, one outer static-final
    // field and one construction instruction in the outer class initialiser.
    // Merely adding a static-final field of the nested type cannot hide a
    // public constructor.
    val runtimeTypes = moduleTypes()
    verifyKotlinMetadataClassification(moduleRuntimeClasses())
    val nestedClassifications = runtimeTypes.filter { it.enclosingClass != null }
        .map(::nestedClassfileClassification)
    val anonymousObjectExpressions = nestedClassifications.filter { it.anonymousObjectExpression }
    val exercisedObjectExpression = exercisedRunnableObjectExpressionClass()
    checkThat(
        anonymousObjectExpressions.map { it.type }.contains(exercisedObjectExpression) &&
            exercisedObjectExpression.interfaces.toList() == listOf(Runnable::class.java) &&
            exercisedObjectExpression.declaredFields.isEmpty(),
        "the exercised non-capturing main Runnable is not an emitted anonymous object expression: " +
            "exercised=${exercisedObjectExpression.name} " +
            "anonymous=${anonymousObjectExpressions.map { it.type.name }}",
    )
    val nested = nestedClassifications.filterNot { it.anonymousObjectExpression }.mapNotNull { classification ->
        val type = classification.type
        val outer = type.enclosingClass
        checkThat(outer != null, "named nested type ${type.name} lost its enclosing class")
        val enclosing = outer!!
        val singletonFields = enclosing.declaredFields.filter { field ->
            Modifier.isStatic(field.modifiers) && Modifier.isFinal(field.modifiers) && field.type == type
        }
        val constructors = type.declaredConstructors.filterNot { it.isSynthetic }
        val constructorCalls = emittedMain.invocations.filter { invocation ->
            invocation.owner == type.name.replace('.', '/') && invocation.name == "<init>"
        }
        val externalConstruction = constructorCalls.filter { invocation ->
            invocation.caller.owner != type.name.replace('.', '/')
        }
        val justifiedCompanion = singletonFields.size == 1 && constructors.isNotEmpty() &&
            constructors.none { Modifier.isPublic(it.modifiers) } &&
            externalConstruction.size == 1 &&
            externalConstruction.single().caller.owner == enclosing.name.replace('.', '/') &&
            externalConstruction.single().caller.name == "<clinit>"
        type.name.takeUnless { justifiedCompanion }
    }
    checkThat(
        nested.isEmpty(),
        "the compiled module contains named nested types, which are prohibited: $nested",
    )
    val topLevelTypes = runtimeTypes.filter { it.enclosingClass == null }
    val checkedConstructionTypes = constructionTypes()
    val abstractConstructionTypes = checkedConstructionTypes.filter { Modifier.isAbstract(it.modifiers) }
    val publiclyConstructible = checkedConstructionTypes.filter { type ->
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
    val privateConstruction = verifyPrivateConstructorCallSites(checkedConstructionTypes)
    val syntheticConstructorBridges = verifySyntheticConstructorBridges(checkedConstructionTypes)
    checkThat(
        publiclyConstructible == withoutTrustClaim,
        "publicly constructible types are ${publiclyConstructible.map { it.simpleName }.sorted()}; " +
            "the machine-justified no-claim types are ${withoutTrustClaim.map { it.simpleName }.sorted()}",
    )
    checkThat(
        publiclyConstructible + privateConstruction == checkedConstructionTypes.toSet(),
        "emitted construction-bearing types were not classified by their construction boundary: " +
            "${checkedConstructionTypes.toSet() - publiclyConstructible - privateConstruction}",
    )
    // The build graph carries no project dependency, so `:ops-keys` and
    // `:ops-evidence` are absent from the compile classpath by construction.
    val buildFile = code(Canon.root.resolve("integration/control-plane/final-review/build.gradle.kts"))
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
    val settings = code(Canon.root.resolve("settings.gradle.kts"))
    checkThat(
        settings.contains("include(\":final-review\")"),
        "settings.gradle.kts does not include :final-review",
    )
    checkThat(
        settings.contains("project(\":final-review\").projectDir = file(\"integration/control-plane/final-review\")"),
        "settings.gradle.kts does not map :final-review to integration/control-plane/final-review",
    )
    println(
        "PROOF isolation sources=${sources.size} emitted_classes=${emittedMain.classNames.size} " +
            "class_references=${emittedMain.referencedClasses.size} " +
            "api_allowlist_size=${apiAllowlist.size} api_allowlist_sha256=${apiAllowlist.sha256} " +
            "declarations=${topLevelTypes.size} " +
            "test_indirect_invocations=${indirectBoundary.testInvocations} " +
            "test_dynamic_sites=${indirectBoundary.testDynamicSites} " +
            "working_test_indirect_constructs=${indirectBoundary.workingTestConstructs} " +
            "source_sets=emitted-code-source " +
            "nested_declarations=${nested.size} " +
            "anonymous_object_expressions=${anonymousObjectExpressions.size} " +
            "construction_types=${checkedConstructionTypes.size} abstract=${abstractConstructionTypes.size} " +
            "public_constructors=${publiclyConstructible.size} " +
            "no_claim_justified=${withoutTrustClaim.size} private_construction=${privateConstruction.size} " +
            "synthetic_constructor_bridges=$syntheticConstructorBridges " +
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
)

private fun isJustifiedExternalFieldType(type: Class<*>): Boolean =
    type.name in immutableExternalLeafTypes || type == java.security.PublicKey::class.java

private fun MethodNode.hasControlFlowSplit(): Boolean =
    tryCatchBlocks.isNotEmpty() || realInstructions().any {
        it is JumpInsnNode || it is LookupSwitchInsnNode || it is TableSwitchInsnNode
    }

private fun fieldDescriptor(field: java.lang.reflect.Field): String = Type.getDescriptor(field.type)

/**
 * Proves that every control-flow predecessor of a retained field write passes
 * through its immediately preceding producer call. Labels between that call
 * and the write are harmless only when no jump, switch or handler targets
 * them. This closes the otherwise invisible `rawValue : frozen(value)` merge:
 * a linear previous-instruction scan sees the freeze call, while one branch
 * enters at the merge label and skips it.
 */
private fun verifyExclusiveWriteProducer(
    write: EmittedFieldAccess,
    producer: EmittedInvocation,
    qualifiedField: String,
) {
    val method = emittedMain.methods[write.caller]
    checkThat(method != null, "$qualifiedField write method is absent from bytecode: ${write.caller}")
    method!!
    val fieldNode = method.instructions.toArray().filterIsInstance<FieldInsnNode>().singleOrNull {
        it.opcode == write.opcode && it.owner == write.owner && it.name == write.name &&
            it.desc == write.descriptor
    }
    checkThat(fieldNode != null, "$qualifiedField does not have one exact write instruction in ${write.caller}")
    fieldNode!!
    var previous = fieldNode.previous
    while (previous != null && previous.opcode < 0) previous = previous.previous
    checkThat(
        previous is MethodInsnNode && previous.owner == producer.owner && previous.name == producer.name &&
            previous.desc == producer.descriptor,
        "$qualifiedField is not written immediately from $producer",
    )

    val mergeLabels = linkedSetOf<LabelNode>()
    var between = previous!!.next
    while (between != null && between !== fieldNode) {
        if (between is LabelNode) mergeLabels += between
        between = between.next
    }
    val alternateEntries = method.instructions.toArray().filter { instruction ->
        when (instruction) {
            is JumpInsnNode -> instruction.label in mergeLabels
            is LookupSwitchInsnNode -> instruction.dflt in mergeLabels || instruction.labels.any { it in mergeLabels }
            is TableSwitchInsnNode -> instruction.dflt in mergeLabels || instruction.labels.any { it in mergeLabels }
            else -> false
        }
    }
    val handlerEntries = method.tryCatchBlocks.filter { it.handler in mergeLabels }
    checkThat(
        alternateEntries.isEmpty() && handlerEntries.isEmpty(),
        "$qualifiedField has a control-flow entry that bypasses its copy producer: " +
            "branches=${alternateEntries.map { it.opcode }} handlers=${handlerEntries.size}",
    )
}

/**
 * Proves that a PublicKey write consumes the exact generatePublic result.
 * Kotlin preserves that result with DUP while its generated non-null check
 * consumes the duplicate; no local, argument or alternate stack value occurs
 * between the factory call and the field write.
 */
private fun verifyGeneratedPublicKeyWrite(
    write: EmittedFieldAccess,
    qualifiedField: String,
) {
    val method = emittedMain.methods[write.caller]
    checkThat(method != null, "$qualifiedField write method is absent from bytecode: ${write.caller}")
    method!!
    val fieldNode = method.instructions.toArray().filterIsInstance<FieldInsnNode>().singleOrNull {
        it.opcode == write.opcode && it.owner == write.owner && it.name == write.name &&
            it.desc == write.descriptor
    }
    checkThat(fieldNode != null, "$qualifiedField does not have one exact write instruction in ${write.caller}")
    fieldNode!!
    val real = method.realInstructions()
    val writeIndex = real.indexOf(fieldNode)
    val factoryCalls = real.take(writeIndex).filterIsInstance<MethodInsnNode>().filter {
        it.opcode == Opcodes.INVOKEVIRTUAL && it.owner == "java/security/KeyFactory" &&
            it.name == "generatePublic" &&
            it.desc == "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;"
    }
    val producer = factoryCalls.singleOrNull()
    val producerIndex = producer?.let(real::indexOf) ?: -1
    val bridge = if (producerIndex >= 0) real.subList(producerIndex + 1, writeIndex) else emptyList()
    checkThat(
        producer != null && bridge.size == 3 && bridge[0].opcode == Opcodes.DUP &&
            (bridge[1] as? LdcInsnNode)?.cst is String &&
            (bridge[2] as? MethodInsnNode).let {
                it != null && it.opcode == Opcodes.INVOKESTATIC &&
                    it.owner == "kotlin/jvm/internal/Intrinsics" &&
                    it.name == "checkNotNullExpressionValue" &&
                    it.desc == "(Ljava/lang/Object;Ljava/lang/String;)V"
            },
        "$qualifiedField is not written from the exact KeyFactory.generatePublic result: " +
            "factory_calls=${factoryCalls.size} bridge=${bridge.map { it.opcode }}",
    )

    val mergeLabels = linkedSetOf<LabelNode>()
    var between = producer!!.next
    while (between != null && between !== fieldNode) {
        if (between is LabelNode) mergeLabels += between
        between = between.next
    }
    val alternateEntries = method.instructions.toArray().filter { instruction ->
        when (instruction) {
            is JumpInsnNode -> instruction.label in mergeLabels
            is LookupSwitchInsnNode -> instruction.dflt in mergeLabels || instruction.labels.any { it in mergeLabels }
            is TableSwitchInsnNode -> instruction.dflt in mergeLabels || instruction.labels.any { it in mergeLabels }
            else -> false
        }
    }
    val handlerEntries = method.tryCatchBlocks.filter { it.handler in mergeLabels }
    checkThat(
        alternateEntries.isEmpty() && handlerEntries.isEmpty(),
        "$qualifiedField has a control-flow entry that bypasses its generated-key producer: " +
            "branches=${alternateEntries.map { it.opcode }} handlers=${handlerEntries.size}",
    )
}

/**
 * Proves the actual producer called at a retained collection write is a
 * straight-line detached copy. A helper may be renamed or moved, but it may not
 * branch, allocate a wrapper, read a field, reload its argument after `copyOf`,
 * or return anything except the exact JDK copy result.
 */
private fun verifyDetachedCopyProducer(
    producer: EmittedInvocation,
    copyOwner: String,
    copyDescriptor: String,
    qualifiedField: String,
) {
    val target = EmittedMethod(producer.owner, producer.name, producer.descriptor)
    val method = emittedMain.methods[target]
    checkThat(
        producer.owner.startsWith(MODULE_PACKAGE.replace('.', '/')) && method != null,
        "$qualifiedField is produced outside the emitted module: $producer",
    )
    method!!
    val instructions = method.realInstructions()
    val calls = instructions.filterIsInstance<MethodInsnNode>()
    val copyCalls = calls.filter {
        it.opcode == Opcodes.INVOKESTATIC && it.owner == copyOwner && it.name == "copyOf" &&
            it.desc == copyDescriptor
    }
    val otherCalls = calls - copyCalls.toSet()
    val copyIndex = copyCalls.singleOrNull()?.let(instructions::indexOf) ?: -1
    val afterCopy = if (copyIndex >= 0) instructions.drop(copyIndex + 1) else instructions
    checkThat(
        !method.hasControlFlowSplit() && copyCalls.size == 1 &&
            otherCalls.all { it.owner == "kotlin/jvm/internal/Intrinsics" && it.name.startsWith("checkNotNull") } &&
            instructions.count { it.opcode == Opcodes.ARETURN } == 1 &&
            instructions.lastOrNull()?.opcode == Opcodes.ARETURN &&
            instructions.none { it is FieldInsnNode || (it is TypeInsnNode && it.opcode == Opcodes.NEW) } &&
            instructions.getOrNull(copyIndex - 1).let { it is VarInsnNode && it.opcode == Opcodes.ALOAD && it.`var` == 0 } &&
            afterCopy.none { it is VarInsnNode || it.opcode in setOf(Opcodes.POP, Opcodes.POP2) },
        "$qualifiedField copy producer $target is not one straight-line return of $copyOwner.copyOf: " +
            instructions.map { it.opcode },
    )
}

/**
 * Derives owned mutable collections from declared concrete collection fields.
 * The exemption is earned only by an exact bytecode topology: one argument-free
 * owner constructor, no branch or handler, one fresh no-arg allocation per
 * field, immediate writes, and no other call or field access. This proves empty
 * initial state and distinct provenance for every construction, including
 * thread names and inputs that no fixture happens to exercise.
 */
private fun deriveOwnedMutableFields(
    allFields: List<Pair<Class<*>, java.lang.reflect.Field>>,
): Set<String> {
    val candidates = allFields.filter { (_, field) ->
        (Collection::class.java.isAssignableFrom(field.type) || Map::class.java.isAssignableFrom(field.type)) &&
            !field.type.isInterface
    }
    val checked = LinkedHashSet<String>()
    candidates.groupBy({ it.first }, { it.second }).forEach { (owner, fields) ->
        val qualified = fields.map { "${owner.name}.${it.name}" }
        checkThat(
            fields.all { field ->
                Modifier.isPrivate(field.modifiers) && Modifier.isFinal(field.modifiers) &&
                    !Modifier.isStatic(field.modifiers)
            },
            "owned mutable fields must be private final instance fields: $qualified",
        )
        val constructors = owner.declaredConstructors.filterNot { it.isSynthetic }
        checkThat(
            constructors.size == 1 && constructors.single().parameterCount == 0,
            "owned mutable fields $qualified lack one exact argument-free owner constructor: $constructors",
        )
        val constructor = constructors.single()
        val descriptor = java.lang.invoke.MethodType.methodType(
            Void.TYPE,
            constructor.parameterTypes.toList(),
        ).descriptorString()
        val emitted = EmittedMethod(owner.name.replace('.', '/'), "<init>", descriptor)
        val node = emittedMain.methods[emitted]
        checkThat(node != null, "owned mutable field constructor is absent from bytecode: $emitted")
        node!!
        val instructions = node.realInstructions()
        val calls = instructions.filterIsInstance<MethodInsnNode>()
        val fieldInstructions = instructions.filterIsInstance<FieldInsnNode>()
        val allocations = instructions.filterIsInstance<TypeInsnNode>().filter { it.opcode == Opcodes.NEW }
        val expectedAllocationCounts = fields.map { Type.getInternalName(it.type) }.groupingBy { it }.eachCount()
        val actualAllocationCounts = allocations.map { it.desc }.groupingBy { it }.eachCount()
        val expectedConstructors = expectedAllocationCounts.mapValues { (_, count) -> count }
        val actualConstructors = calls.filter {
            it.opcode == Opcodes.INVOKESPECIAL && it.name == "<init>" && it.desc == "()V" &&
                it.owner in expectedAllocationCounts
        }.map { it.owner }.groupingBy { it }.eachCount()
        val superCalls = calls.filter {
            it.opcode == Opcodes.INVOKESPECIAL && it.name == "<init>" && it.owner == Type.getInternalName(owner.superclass)
        }
        checkThat(
            !node.hasControlFlowSplit() && actualAllocationCounts == expectedAllocationCounts &&
                actualConstructors == expectedConstructors && superCalls.size == 1 &&
                calls.size == fields.size + 1 &&
                fieldInstructions.size == fields.size &&
                fieldInstructions.all { it.opcode == Opcodes.PUTFIELD && it.owner == emitted.owner &&
                    fields.any { field -> it.name == field.name && it.desc == fieldDescriptor(field) } },
            "owned mutable constructor $emitted is not exact fresh empty allocation topology: " +
                "allocations=$actualAllocationCounts calls=${calls.map { "${it.owner}.${it.name}${it.desc}" }} " +
                "fields=${fieldInstructions.map { "${it.opcode}:${it.owner}.${it.name}${it.desc}" }}",
        )
        fields.forEach { field ->
            val write = instructions.singleOrNull {
                it is FieldInsnNode && it.opcode == Opcodes.PUTFIELD && it.owner == emitted.owner &&
                    it.name == field.name && it.desc == fieldDescriptor(field)
            } as? FieldInsnNode
            val index = write?.let(instructions::indexOf) ?: -1
            val site = if (index >= 4) instructions.subList(index - 4, index + 1) else emptyList()
            checkThat(
                site.size == 5 &&
                    (site[0] as? VarInsnNode).let {
                        it != null && it.opcode == Opcodes.ALOAD && it.`var` == 0
                    } &&
                    (site[1] as? TypeInsnNode).let {
                        it != null && it.opcode == Opcodes.NEW && it.desc == Type.getInternalName(field.type)
                    } &&
                    site[2].opcode == Opcodes.DUP &&
                    (site[3] as? MethodInsnNode).let {
                        it != null && it.opcode == Opcodes.INVOKESPECIAL && it.owner == Type.getInternalName(field.type) &&
                            it.name == "<init>" && it.desc == "()V"
                    },
                "${owner.name}.${field.name} is not written immediately from its own fresh empty allocation",
            )
        }
        val referenceReturningMethods = owner.declaredMethods.filterNot { Modifier.isStatic(it.modifiers) }
            .filter { method ->
                val result = method.returnType
                result != Void.TYPE && !result.isPrimitive && result != String::class.java && !result.isEnum
            }
            .map { it.name }
        checkThat(
            referenceReturningMethods.isEmpty(),
            "owned mutable fields $qualified can escape through methods=$referenceReturningMethods",
        )
        checked += qualified
    }
    println(
        "PROOF owned mutable fields=$checked bytecode_derived=${checked.size} " +
            "straight_line_constructors=${candidates.map { it.first }.toSet().size} reference_accessors=0 aliases=0",
    )
    return checked
}

private data class EnumCacheCensus(
    val fields: Set<String>,
    val enums: Int,
)

/**
 * Derives the only compiler enum-cache allowance from exact bytecode sites.
 * Every enum must have one synthetic array cache and one entries cache. The
 * array has one compiler builder write and exactly the two compiler reads; the
 * entries field has one `enumEntries` write and one getter read. Extra arrays,
 * post-write mutation, alternate write sites and look-alike fields all fail.
 */
private fun deriveCompilerEnumCaches(): EnumCacheCensus {
    val enumTypes = moduleRuntimeClasses().filter { it.isEnum }
    val checked = LinkedHashSet<String>()
    enumTypes.forEach { owner ->
        val ownerName = owner.name.replace('.', '/')
        val fields = owner.declaredFields.filter {
            it.isSynthetic && Modifier.isStatic(it.modifiers) && Modifier.isFinal(it.modifiers)
        }
        val arrays = fields.filter { it.type.isArray && it.type.componentType == owner }
        val entries = fields.filter { it.type.name == "kotlin.enums.EnumEntries" }
        checkThat(
            arrays.size == 1 && entries.size == 1,
            "${owner.name} has compiler-cache candidates arrays=${arrays.map { it.name }} " +
                "entries=${entries.map { it.name }}; expected one exact pair",
        )
        val arrayField = arrays.single()
        val entriesField = entries.single()
        val arrayDescriptor = fieldDescriptor(arrayField)
        val entriesDescriptor = fieldDescriptor(entriesField)
        val arrayAccesses = emittedMain.fieldAccesses.filter {
            it.owner == ownerName && it.name == arrayField.name && it.descriptor == arrayDescriptor
        }
        val arrayWrites = arrayAccesses.filter { it.opcode == Opcodes.PUTSTATIC }
        val arrayReads = arrayAccesses.filter { it.opcode == Opcodes.GETSTATIC }
        val builderCall = arrayWrites.singleOrNull()?.immediateProducer
        val builder = builderCall?.let { emittedMain.methods[EmittedMethod(it.owner, it.name, it.descriptor)] }
        val builderInstructions = builder?.realInstructions().orEmpty()
        val constantFields = owner.enumConstants.map { constant -> (constant as Enum<*>).name }
        val builderConstantReads = builderInstructions.filterIsInstance<FieldInsnNode>().filter {
            it.opcode == Opcodes.GETSTATIC && it.owner == ownerName && it.desc == "L$ownerName;"
        }.map { it.name }
        checkThat(
            arrayWrites.size == 1 && arrayWrites.single().caller == EmittedMethod(ownerName, "<clinit>", "()V") &&
                builderCall?.owner == ownerName && builderCall.descriptor == "()$arrayDescriptor" &&
                builder != null && !builder.hasControlFlowSplit() &&
                builderInstructions.count {
                    it is TypeInsnNode && it.opcode == Opcodes.ANEWARRAY && it.desc == ownerName
                } == 1 &&
                builderInstructions.count { it.opcode == Opcodes.AASTORE } == constantFields.size &&
                builderInstructions.count { it.opcode == Opcodes.ARETURN } == 1 &&
                builderInstructions.lastOrNull()?.opcode == Opcodes.ARETURN &&
                builderInstructions.none { it is MethodInsnNode } && builderConstantReads == constantFields &&
                arrayReads.size == 2 &&
                arrayReads.count { it.caller == EmittedMethod(ownerName, "<clinit>", "()V") } == 1 &&
                arrayReads.count { it.caller.descriptor == "()$arrayDescriptor" } == 1,
            "${owner.name}.${arrayField.name} is not the exact compiler values cache: " +
                "writes=$arrayWrites reads=${arrayReads.map { it.caller }} builder=$builderCall",
        )

        val entriesAccesses = emittedMain.fieldAccesses.filter {
            it.owner == ownerName && it.name == entriesField.name && it.descriptor == entriesDescriptor
        }
        val entriesWrites = entriesAccesses.filter { it.opcode == Opcodes.PUTSTATIC }
        val entriesReads = entriesAccesses.filter { it.opcode == Opcodes.GETSTATIC }
        val entriesCall = entriesWrites.singleOrNull()?.immediateProducer
        val clinit = emittedMain.methods[EmittedMethod(ownerName, "<clinit>", "()V")]
        val clinitInstructions = clinit?.realInstructions().orEmpty()
        val entriesWriteNode = clinitInstructions.singleOrNull {
            it is FieldInsnNode && it.opcode == Opcodes.PUTSTATIC && it.owner == ownerName &&
                it.name == entriesField.name && it.desc == entriesDescriptor
        }
        val entriesWriteIndex = clinitInstructions.indexOf(entriesWriteNode)
        val entriesSite = if (entriesWriteIndex >= 3) {
            clinitInstructions.subList(entriesWriteIndex - 3, entriesWriteIndex + 1)
        } else {
            emptyList()
        }
        checkThat(
            entriesWrites.size == 1 && entriesWrites.single().caller == EmittedMethod(ownerName, "<clinit>", "()V") &&
                entriesCall?.owner == "kotlin/enums/EnumEntriesKt" && entriesCall.name == "enumEntries" &&
                entriesCall.descriptor == "([Ljava/lang/Enum;)Lkotlin/enums/EnumEntries;" &&
                entriesReads.size == 1 && entriesReads.single().caller.descriptor == "()$entriesDescriptor" &&
                entriesSite.size == 4 &&
                (entriesSite[0] as? FieldInsnNode).let {
                    it != null && it.opcode == Opcodes.GETSTATIC && it.owner == ownerName && it.name == arrayField.name &&
                        it.desc == arrayDescriptor
                } &&
                (entriesSite[1] as? TypeInsnNode).let {
                    it != null && it.opcode == Opcodes.CHECKCAST && it.desc == "[Ljava/lang/Enum;"
                } &&
                entriesSite[2] is MethodInsnNode &&
                clinitInstructions.none { it.opcode == Opcodes.AASTORE },
            "${owner.name}.${entriesField.name} is not the exact compiler entries cache: " +
                "writes=$entriesWrites reads=${entriesReads.map { it.caller }} site=${entriesSite.map { it.opcode }}",
        )
        checked += "${owner.name}.${arrayField.name}"
        checked += "${owner.name}.${entriesField.name}"
    }
    return EnumCacheCensus(checked, enumTypes.size)
}

private data class DeclaredStateCensus(
    val fields: Int,
    val collectionFields: Int,
    val externalFields: Int,
    val internallyMutableScalars: Int,
    val enumCaches: Int,
    val enums: Int,
)

/**
 * Derives the retained-state boundary from every emitted field declaration.
 *
 * A `List`, `Set` or `Map` field admits caller-owned mutable implementations,
 * regardless of the values fixtures happen to put in it. Every write to such a
 * field must therefore be exclusively produced by the matching freeze helper.
 * This is deliberately control-flow-aware instruction-site equality: a
 * conditional raw branch that merges after the helper has an alternate entry
 * to the `putfield` and fails. Arrays have no immutable state and are rejected.
 */
private fun verifyDeclaredFieldStates(
    ownedMutableFields: Set<String>,
    compilerEnumCaches: EnumCacheCensus,
): DeclaredStateCensus {
    val types = moduleRuntimeClasses()
    val moduleClasses = types.toSet()
    val allFields = types.flatMap { owner -> owner.declaredFields.map { owner to it } }
    var collections = 0
    var external = 0
    var internalMutableScalars = 0
    var enumCaches = 0

    checkThat(
        !isJustifiedExternalFieldType(java.util.Date::class.java),
        "the external-state classifier accepted mutable java.util.Date",
    )

    allFields.forEach { (owner, field) ->
        val qualifiedName = "${owner.name}.${field.name}"
        if (qualifiedName in compilerEnumCaches.fields) {
            enumCaches++
            return@forEach
        }
        if (qualifiedName in ownedMutableFields) return@forEach

        val fieldType = field.type
        val writes = emittedMain.fieldAccesses.filter { access ->
            access.owner == owner.name.replace('.', '/') && access.name == field.name &&
                access.descriptor == fieldType.descriptorString() &&
                access.opcode in setOf(Opcodes.PUTFIELD, Opcodes.PUTSTATIC)
        }
        val mutableContainer = Map::class.java.isAssignableFrom(fieldType) ||
            Collection::class.java.isAssignableFrom(fieldType)
        if (fieldType in moduleClasses && !fieldType.isPrimitive && !fieldType.isEnum &&
            !Modifier.isFinal(fieldType.modifiers)
        ) {
            checkThat(
                fieldType.isSealed && fieldType.permittedSubclasses.all { it in moduleClasses },
                "$qualifiedName has open module-declared state ${fieldType.name}",
            )
        }
        when {
            fieldType.isArray -> checkThat(
                false,
                "$qualifiedName is array-typed (${fieldType.name}); arrays have no immutable retained state",
            )
            mutableContainer -> {
                collections++
                val (copyOwner, copyDescriptor) = when {
                    Map::class.java.isAssignableFrom(fieldType) ->
                        "java/util/Map" to "(Ljava/util/Map;)Ljava/util/Map;"
                    Set::class.java.isAssignableFrom(fieldType) ->
                        "java/util/Set" to "(Ljava/util/Collection;)Ljava/util/Set;"
                    else -> "java/util/List" to "(Ljava/util/Collection;)Ljava/util/List;"
                }
                val producer = writes.singleOrNull()?.immediateProducer
                checkThat(
                    Modifier.isFinal(field.modifiers) && writes.size == 1 && producer != null,
                    "$qualifiedName admits mutable implementations and lacks one immediate emitted snapshot producer: $writes",
                )
                verifyExclusiveWriteProducer(writes.single(), producer!!, qualifiedName)
                verifyDetachedCopyProducer(producer, copyOwner, copyDescriptor, qualifiedName)
            }
            fieldType == java.security.PublicKey::class.java -> {
                external++
                val write = writes.singleOrNull()
                val constructor = owner.declaredConstructors.singleOrNull { candidate ->
                    java.lang.invoke.MethodType.methodType(
                        Void.TYPE,
                        candidate.parameterTypes.toList(),
                    ).descriptorString() == write?.caller?.descriptor
                }
                checkThat(
                    Modifier.isFinal(field.modifiers) && writes.size == 1 && write?.caller?.name == "<init>" &&
                        constructor != null &&
                        constructor.parameterTypes.none(java.security.PublicKey::class.java::isAssignableFrom),
                    "$qualifiedName is not a final constructor-only generated-key field: $writes",
                )
                verifyGeneratedPublicKeyWrite(write!!, qualifiedName)
            }
            !fieldType.isPrimitive && fieldType !in immutableScalarTypes && !fieldType.isEnum &&
                fieldType !in moduleClasses -> {
                external++
                checkThat(
                    isJustifiedExternalFieldType(fieldType),
                    "$qualifiedName admits unproved external state ${fieldType.name}",
                )
            }
        }

        if (!Modifier.isFinal(field.modifiers)) {
            internalMutableScalars++
            val constructors = owner.declaredConstructors.filterNot { it.isSynthetic }
            val escapingMethods = types.flatMap { type -> type.declaredMethods.toList() }.filter { method ->
                method.returnType.isAssignableFrom(owner)
            }
            val retainingFields = allFields.filter { (otherOwner, otherField) ->
                otherOwner != owner || otherField != field
            }.filter { (_, otherField) -> otherField.type.isAssignableFrom(owner) }
            checkThat(
                Modifier.isPrivate(field.modifiers) &&
                    (fieldType.isPrimitive || fieldType in immutableScalarTypes) &&
                    constructors.isNotEmpty() && constructors.all { Modifier.isPrivate(it.modifiers) } &&
                    escapingMethods.isEmpty() && retainingFields.isEmpty(),
                "$qualifiedName is mutable state that can escape its private transient owner: " +
                    "constructors=$constructors methods=$escapingMethods fields=$retainingFields",
            )
        }
    }

    checkThat(
        enumCaches == compilerEnumCaches.fields.size,
        "only $enumCaches of ${compilerEnumCaches.fields.size} derived enum caches entered the field census",
    )
    return DeclaredStateCensus(
        allFields.size,
        collections,
        external,
        internalMutableScalars,
        enumCaches,
        compilerEnumCaches.enums,
    )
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
 * This check derives the inspected set from every field of every emitted type,
 * its declared type and every bytecode write to it. Fixture state is not an
 * input to that census. Live values below test only the freeze implementation;
 * they do not decide which production fields are checked.
 */
internal fun testNoRetainedMutableState() {
    val types = moduleRuntimeClasses()
    val allFields = types.flatMap { owner -> owner.declaredFields.map { owner to it } }
    val checkedOwnedMutableFields = deriveOwnedMutableFields(allFields)
    val compilerEnumCaches = deriveCompilerEnumCaches()
    val declaredStates = verifyDeclaredFieldStates(checkedOwnedMutableFields, compilerEnumCaches)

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
    println(
        "PROOF no retained mutable state declared_fields=${declaredStates.fields} " +
            "mutable_capable_collections=${declaredStates.collectionFields} " +
            "external_fields=${declaredStates.externalFields} " +
            "internally_mutable_scalars=${declaredStates.internallyMutableScalars} " +
            "owned_mutable_justified=${checkedOwnedMutableFields.size} " +
            "enums=${declaredStates.enums} enum_caches=${declaredStates.enumCaches} " +
            "bytecode_defined_boundary=1 sample_defined_boundary=0",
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
    val before = listedPaths(Canon.root.resolve("integration/control-plane/final-review"))
    FinalReviewInputs.finalSummaryBindings(
        FinalReviewVerdicts.accept(
            Fixture.passingEnvelopes(accepted),
            Fixture.verdictSchema(),
            accepted,
            trustSet,
            Fixture.FINAL_CANDIDATE,
        ),
    )
    val after = listedPaths(Canon.root.resolve("integration/control-plane/final-review"))
    checkThat(before == after, "the module changed its own directory: ${after - before.toSet()}")
    println(
        "PROOF producer request_octets=${bytes.size} request_digest=${accepted.sha256.take(16)} " +
            "projection_octets=${produced.size} projection_matches_verifier=${produced.contentEquals(recovered)} " +
            "directory_entries=${after.size}",
    )
}
