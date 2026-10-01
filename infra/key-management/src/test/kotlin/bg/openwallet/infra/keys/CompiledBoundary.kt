package bg.openwallet.infra.keys

import java.nio.file.Path

/** Entry of the Gradle task `opsKeysCompiledBoundary`: every argument is `<class directory>|<real project directory>|RAN or SKIPPED` of a registered compileKotlin task. */
fun main(args: Array<String>) {
    val outputs = args.map { argument ->
        val (classes, project, state) = argument.split("|")
        check(state == "RAN" || state == "SKIPPED") { "unknown compile state in $argument" }
        CompiledOutput(Path.of(classes), Path.of(project), state == "RAN")
    }
    assertNoCompiledBrokerReference(outputs)
    outputs.forEach { println("compiled-boundary project ${it.project} ${if (it.ran) "RAN" else "SKIPPED"}") }
    println("OPS-KEYS compiled-boundary passed: ${args.size} class directories")
}
