package bg.openwallet.conformance

import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.DuplicateKeyException
import org.yaml.snakeyaml.constructor.SafeConstructor
import org.yaml.snakeyaml.error.YAMLException

private const val duplicateMember = "DUPLICATE_YAML_MEMBER"
private const val invalidDocument = "INVALID_YAML_DOCUMENT"

fun main(arguments: Array<String>) {
    if (arguments.size != 1) {
        System.err.println("$invalidDocument:expected one document path")
        exitProcess(64)
    }
    val options = LoaderOptions().apply {
        isAllowDuplicateKeys = false
        setAllowRecursiveKeys(false)
        maxAliasesForCollections = 0
    }
    try {
        Files.newInputStream(Path.of(arguments.single())).use { input ->
            Yaml(SafeConstructor(options)).load<Any?>(input)
        }
    } catch (caught: YAMLException) {
        val reason = if (caught is DuplicateKeyException) duplicateMember else invalidDocument
        System.err.println(reason)
        exitProcess(2)
    }
}
