package bg.openwallet.integration.finalreview

import java.nio.file.Files
import java.nio.file.Path
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ConstantDynamic
import org.objectweb.asm.Handle
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.MultiANewArrayInsnNode
import org.objectweb.asm.tree.TypeInsnNode

/** One method in the classfile that actually carries its bytecode. */
internal data class EmittedMethod(
    val owner: String,
    val name: String,
    val descriptor: String,
) {
    override fun toString(): String = "$owner.$name$descriptor"
}

/** One invocation instruction, resolved through the classfile constant pool. */
internal data class EmittedInvocation(
    val caller: EmittedMethod,
    val owner: String,
    val name: String,
    val descriptor: String,
)

/** A bootstrap reached through an invokedynamic instruction or dynamic constant. */
internal data class EmittedDynamicSite(
    val caller: EmittedMethod,
    val name: String,
    val descriptor: String,
    val bootstrap: Handle,
    val constant: Boolean,
)

/** One method/field handle embedded in a constant or bootstrap argument. */
internal data class EmittedHandleReference(
    val caller: EmittedMethod,
    val handle: Handle,
)

/** One field instruction, resolved through the classfile constant pool. */
internal data class EmittedFieldAccess(
    val caller: EmittedMethod,
    val owner: String,
    val name: String,
    val descriptor: String,
    val opcode: Int,
    val immediateProducer: EmittedInvocation?,
)

/** One typed exception-table entry in emitted bytecode. */
internal data class EmittedCatch(
    val method: EmittedMethod,
    val caughtType: String?,
)

internal fun MethodNode.realInstructions(): List<AbstractInsnNode> =
    instructions.toArray().filter { it.opcode >= 0 }

private fun MutableSet<String>.addType(type: Type) {
    when (type.sort) {
        Type.ARRAY -> addType(type.elementType)
        Type.OBJECT -> add(type.internalName)
        Type.METHOD -> {
            type.argumentTypes.forEach(::addType)
            addType(type.returnType)
        }
    }
}

private fun MutableSet<String>.addDescriptor(descriptor: String) {
    addType(if (descriptor.startsWith("(")) Type.getMethodType(descriptor) else Type.getType(descriptor))
}

private fun MutableSet<String>.addConstant(
    value: Any?,
    caller: EmittedMethod? = null,
    dynamicSites: MutableList<EmittedDynamicSite>? = null,
    handles: MutableList<EmittedHandleReference>? = null,
) {
    when (value) {
        is Type -> addType(value)
        is Handle -> {
            add(value.owner)
            addDescriptor(value.desc)
            if (caller != null && handles != null) handles += EmittedHandleReference(caller, value)
        }
        is ConstantDynamic -> {
            addDescriptor(value.descriptor)
            addConstant(value.bootstrapMethod, caller, dynamicSites, handles)
            if (caller != null && dynamicSites != null) {
                dynamicSites += EmittedDynamicSite(
                    caller,
                    value.name,
                    value.descriptor,
                    value.bootstrapMethod,
                    constant = true,
                )
            }
            repeat(value.bootstrapMethodArgumentCount) { index ->
                addConstant(value.getBootstrapMethodArgument(index), caller, dynamicSites, handles)
            }
        }
        is Array<*> -> value.forEach { addConstant(it, caller, dynamicSites, handles) }
    }
}

/**
 * The complete JVM topology emitted for one source set.
 *
 * ASM reads every regular classfile below the compiler output root. The path,
 * declared-name and uniqueness checks make that filesystem boundary explicit;
 * the retained tree nodes then expose declarations, control flow, allocations,
 * field writes, array stores, exception handlers and call sites without source
 * spelling, reflection samples or a hand-written classfile parser.
 */
internal class ClassfileInventory private constructor(
    val classes: Map<String, ClassNode>,
    val methods: Map<EmittedMethod, MethodNode>,
    val classNames: Set<String>,
    val referencedClasses: Set<String>,
    val invocations: List<EmittedInvocation>,
    val dynamicSites: List<EmittedDynamicSite>,
    val handles: List<EmittedHandleReference>,
    val fieldAccesses: List<EmittedFieldAccess>,
    val catches: List<EmittedCatch>,
) {
    /**
     * Exact external API surface carried by these emitted classfiles.
     *
     * Rows are deliberately caller-independent: this is an API allowlist, not
     * a source-layout or call-count snapshot. Descriptor and handle details are
     * retained, so overloads, field writes and bootstrap substitutions remain
     * distinct permissions.
     */
    fun externalApiAllowlist(modulePrefix: String): List<String> {
        fun external(owner: String): Boolean = !owner.startsWith(modulePrefix)
        val rows = linkedSetOf<String>()
        referencedClasses.filter(::external).forEach { rows += "TYPE $it" }
        invocations.filter { external(it.owner) }.forEach {
            rows += "METHOD ${it.owner}.${it.name}${it.descriptor}"
        }
        fieldAccesses.filter { external(it.owner) }.forEach {
            rows += "FIELD ${it.opcode} ${it.owner}.${it.name}:${it.descriptor}"
        }
        handles.filter { external(it.handle.owner) }.forEach {
            val handle = it.handle
            rows += "HANDLE ${handle.tag} ${handle.owner}.${handle.name}${handle.desc} interface=${handle.isInterface}"
        }
        dynamicSites.forEach { site ->
            val bootstrap = site.bootstrap
            rows += "DYNAMIC constant=${site.constant} ${site.name}${site.descriptor} -> " +
                "${bootstrap.tag} ${bootstrap.owner}.${bootstrap.name}${bootstrap.desc} " +
                "interface=${bootstrap.isInterface}"
        }
        return rows.sorted()
    }

    companion object {
        fun read(classesRoot: Path): ClassfileInventory {
            val entries = Files.walk(classesRoot)
            val paths = entries.filter {
                Files.isRegularFile(it) && !Files.isSymbolicLink(it) && it.fileName.toString().endsWith(".class")
            }
                .sorted()
                .toList()
            entries.close()
            require(paths.isNotEmpty()) { "classfile inventory is empty at $classesRoot" }

            val nodes = paths.map { path ->
                val node = ClassNode()
                ClassReader(Files.readAllBytes(path)).accept(node, ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
                val pathName = classesRoot.relativize(path).toString()
                    .removeSuffix(".class")
                    .replace('\\', '/')
                require(node.name == pathName) { "classfile $path declares ${node.name}, expected $pathName" }
                node
            }
            val classes = nodes.associateBy { it.name }
            require(classes.size == nodes.size) { "duplicate emitted class names under $classesRoot" }

            val referencedClasses = linkedSetOf<String>()
            val methods = linkedMapOf<EmittedMethod, MethodNode>()
            val invocations = mutableListOf<EmittedInvocation>()
            val dynamicSites = mutableListOf<EmittedDynamicSite>()
            val handles = mutableListOf<EmittedHandleReference>()
            val fieldAccesses = mutableListOf<EmittedFieldAccess>()
            val catches = mutableListOf<EmittedCatch>()
            nodes.forEach { node ->
                node.superName?.let(referencedClasses::add)
                referencedClasses += node.interfaces
                node.fields.forEach { field ->
                    referencedClasses.addDescriptor(field.desc)
                    field.signature?.let { signature ->
                        Regex("L([^;<:]+)").findAll(signature).forEach { referencedClasses += it.groupValues[1] }
                    }
                    referencedClasses.addConstant(field.value)
                }
                node.methods.forEach { methodNode ->
                    val emitted = EmittedMethod(node.name, methodNode.name, methodNode.desc)
                    require(methods.put(emitted, methodNode) == null) { "duplicate emitted method $emitted" }
                    referencedClasses.addDescriptor(methodNode.desc)
                    referencedClasses += methodNode.exceptions
                    methodNode.tryCatchBlocks.forEach { handler ->
                        catches += EmittedCatch(emitted, handler.type)
                        handler.type?.let(referencedClasses::add)
                    }
                    val instructions = methodNode.instructions.toArray()
                    instructions.forEachIndexed { index, instruction ->
                        when (instruction) {
                            is MethodInsnNode -> {
                                referencedClasses += instruction.owner
                                referencedClasses.addDescriptor(instruction.desc)
                                invocations += EmittedInvocation(
                                    emitted,
                                    instruction.owner,
                                    instruction.name,
                                    instruction.desc,
                                )
                            }
                            is InvokeDynamicInsnNode -> {
                                referencedClasses.addDescriptor(instruction.desc)
                                referencedClasses.addConstant(instruction.bsm, emitted, dynamicSites, handles)
                                referencedClasses.addConstant(instruction.bsmArgs, emitted, dynamicSites, handles)
                                dynamicSites += EmittedDynamicSite(
                                    emitted,
                                    instruction.name,
                                    instruction.desc,
                                    instruction.bsm,
                                    constant = false,
                                )
                            }
                            is FieldInsnNode -> {
                                referencedClasses += instruction.owner
                                referencedClasses.addDescriptor(instruction.desc)
                                val producer = instructions.asSequence().take(index).lastOrNull { it.opcode >= 0 }
                                fieldAccesses += EmittedFieldAccess(
                                    emitted,
                                    instruction.owner,
                                    instruction.name,
                                    instruction.desc,
                                    instruction.opcode,
                                    (producer as? MethodInsnNode)?.let {
                                        EmittedInvocation(emitted, it.owner, it.name, it.desc)
                                    },
                                )
                            }
                            is TypeInsnNode -> {
                                if (instruction.desc.startsWith("[")) {
                                    referencedClasses.addDescriptor(instruction.desc)
                                } else {
                                    referencedClasses += instruction.desc
                                }
                            }
                            is MultiANewArrayInsnNode -> referencedClasses.addDescriptor(instruction.desc)
                            is LdcInsnNode ->
                                referencedClasses.addConstant(instruction.cst, emitted, dynamicSites, handles)
                        }
                    }
                }
            }
            return ClassfileInventory(
                classes,
                methods,
                classes.keys,
                referencedClasses,
                invocations,
                dynamicSites,
                handles,
                fieldAccesses,
                catches,
            )
        }
    }
}
