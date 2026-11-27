package bg.openwallet.rpreg

import java.nio.file.Files
import java.nio.file.Path

private data class BeanFunction(val source: Path, val name: String, val parameters: List<String>, val returnType: String)

internal fun productionBeanClosure() {
    val root = Path.of(System.getProperty("bgow.repository.root", ".")).toAbsolutePath().normalize()
    val sources = Files.walk(root).use { paths ->
        paths.filter(Files::isRegularFile)
            .filter { path ->
                val relative = root.relativize(path).toString().replace('\\', '/')
                val segments = relative.split('/')
                "/src/main/" in "/$relative" && (relative.endsWith(".kt") || relative.endsWith(".java")) &&
                    !relative.startsWith("upstream/") && "/build/" !in "/$relative" &&
                    segments.none { it.startsWith(".") }
            }
            .sorted()
            .toList()
    }
    val javaBeans = sources.filter { it.toString().endsWith(".java") && "@Bean" in Files.readString(it) }
    check(javaBeans.isEmpty()) { "production @Bean Java parsing is required for: $javaBeans" }
    val beanFunctions = sources.filter { it.toString().endsWith(".kt") }.flatMap(::parseKotlinBeans)
    val componentTypes = sources.filter { it.toString().endsWith(".kt") }.flatMap(::parseKotlinComponentTypes).toSet()
    val producerTypes = beanFunctions.map(BeanFunction::returnType).toSet() + componentTypes
    val frameworkTypes = setOf(
        "Environment", "ApplicationContext", "ConfigurableApplicationContext", "BeanFactory", "ResourceLoader",
    )
    val missing = beanFunctions.flatMap { bean ->
        bean.parameters.filter { it !in producerTypes && it !in frameworkTypes }.map { parameter ->
            "${root.relativize(bean.source)}#${bean.name}:$parameter"
        }
    }
    beanFunctions.forEach { bean ->
        val parameters = bean.parameters.joinToString(",").ifEmpty { "NONE" }
        println("PRODUCTION_BEAN source=${root.relativize(bean.source)} bean=${bean.name} parameters=$parameters producer=${bean.returnType}")
    }
    check(missing.isEmpty()) {
        "production @Bean parameter type has no producer outside src/test: ${missing.joinToString("; ")}"
    }
    println("PROOF production-bean-closure beans=${beanFunctions.size} parameter_types=${beanFunctions.flatMap(BeanFunction::parameters).toSet().size} missing=0")
}

private fun parseKotlinBeans(path: Path): List<BeanFunction> {
    val source = Files.readString(path)
    val beanCount = Regex("@Bean\\b").findAll(source).count()
    val expression = Regex(
        """@Bean(?:\s*\([^)]*\))?\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)\s*:\s*([^=\{\n]+)""",
        setOf(RegexOption.DOT_MATCHES_ALL),
    )
    val functions = expression.findAll(source).map { match ->
        val parameters = splitParameters(match.groupValues[2]).map { parameter ->
            val type = parameter.substringAfter(':', "").trim()
            check(type.isNotEmpty()) { "untyped production bean parameter in $path: $parameter" }
            simpleType(type)
        }
        BeanFunction(path, match.groupValues[1], parameters, simpleType(match.groupValues[3]))
    }.toList()
    check(functions.size == beanCount) {
        "every production @Bean must have an explicit parseable return type: $path expected=$beanCount parsed=${functions.size}"
    }
    return functions
}

private fun parseKotlinComponentTypes(path: Path): List<String> {
    val source = Files.readString(path)
    return Regex(
        """@(Component|Service|Repository)\b(?:\([^)]*\))?\s+(?:public\s+|internal\s+)?(?:data\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)""",
    ).findAll(source).map { it.groupValues[2] }.toList()
}

private fun splitParameters(value: String): List<String> {
    if (value.isBlank()) return emptyList()
    val result = mutableListOf<String>()
    var angleDepth = 0
    var parenthesisDepth = 0
    var start = 0
    value.forEachIndexed { index, character ->
        when (character) {
            '<' -> angleDepth += 1
            '>' -> angleDepth -= 1
            '(' -> parenthesisDepth += 1
            ')' -> parenthesisDepth -= 1
            ',' -> if (angleDepth == 0 && parenthesisDepth == 0) {
                result += value.substring(start, index).trim()
                start = index + 1
            }
        }
        check(angleDepth >= 0 && parenthesisDepth >= 0) { "malformed bean parameter list" }
    }
    check(angleDepth == 0 && parenthesisDepth == 0) { "malformed bean parameter list" }
    result += value.substring(start).trim()
    return result.filter(String::isNotEmpty)
}

private fun simpleType(value: String): String {
    val normalized = value.trim().removeSuffix("?").substringBefore('<').trim()
    return normalized.substringAfterLast('.')
}
