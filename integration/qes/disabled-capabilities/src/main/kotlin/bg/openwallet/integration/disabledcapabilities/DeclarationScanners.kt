package bg.openwallet.integration.disabledcapabilities

/** One declared name; [toString] is its `path:kind:name` inventory entry. */
internal data class Declaration(val path: String, val kind: String, val name: String) {
    override fun toString(): String = "$path:$kind:$name"
}

/**
 * Declarations of one source, read by an iterative scanner over [SourceTokens]:
 * literals are opaque tokens, comments are gone and every bracket group is
 * pre-matched, so no scanner recurses or re-lexes text. A source the lexer
 * cannot close fails closed with [parseFailure] instead of being skipped.
 */
internal fun declarationsOf(path: String, source: String, language: SourceLanguage, parseFailure: String): List<Declaration> {
    val tokens = SourceTokens.of(source, language, "$parseFailure $path")
    return when (language) {
        SourceLanguage.KOTLIN -> KotlinDeclarations(path, tokens).scan()
        SourceLanguage.SWIFT -> SwiftDeclarations(path, tokens).scan()
        SourceLanguage.JAVA -> JavaDeclarations(path, tokens).scan()
        SourceLanguage.GROOVY -> throw ProofFailure("unsupported declaration language: $language")
    }
}

private val CLOSERS = setOf(")", "]", "}")

/** Skips a run of `@Annotation`, `@Qualified.Name<T>(args)`, `@use:Site`, `@site : Name` and `@[A B]`. */
private fun SourceTokens.skipAnnotations(start: Int): Int? {
    var i = start
    while (punct(i, "@")) {
        i++
        if (identifierAt(i) != null && punct(i + 1, ":")) i += 2
        if (punct(i, "[")) {
            i = partner(i) + 1
            continue
        }
        identifierAt(i) ?: return null
        i++
        while (punct(i, ".") && identifierAt(i + 1) != null) i += 2
        if (punct(i, "<")) i = angleGroupEnd(i) ?: return null
        if (punct(i, "(")) i = partner(i) + 1
    }
    return i
}

/**
 * The index after the `>` closing the type-argument list opened at [open],
 * skipping bracket groups (function types) and `->`; null when a statement
 * or expression boundary shows `<` was a comparison.
 */
private fun SourceTokens.angleGroupEnd(open: Int): Int? {
    var depth = 0
    var i = open
    while (i < size) {
        val token = this[i]!!
        when {
            token.isPunct("<") -> depth++
            token.isPunct(">") -> if (--depth == 0) return i + 1
            isOpener(i) -> {
                i = partner(i) + 1
                continue
            }
            token.kind == TokenKind.PUNCT && token.text in ANGLE_GROUP_BOUNDARIES -> return null
        }
        i++
    }
    return null
}

private val ANGLE_GROUP_BOUNDARIES = setOf("{", "}", ")", "]", ";", "=", "&&", "||")

/** The `{` opening the body of the type whose header starts at [from], or null when the header ends first. */
private fun SourceTokens.typeBody(from: Int, stopWords: Set<String>): Int? {
    var i = from
    while (i < size) {
        val token = this[i]!!
        when {
            token.isPunct("{") -> return i
            isOpener(i) -> i = partner(i) + 1
            token.isPunct(";") || token.kind == TokenKind.PUNCT && token.text in CLOSERS -> return null
            token.isWord && token.text in stopWords -> return null
            else -> i++
        }
    }
    return null
}

/** Kotlin enum entries and Java enum constants: `@A NAME(args) { body },` up to the first `;` or the body end. */
private fun SourceTokens.enumEntries(open: Int): List<String> = buildList {
    val close = partner(open)
    var i = open + 1
    while (i < close) {
        i = skipAnnotations(i) ?: return@buildList
        add(identifierAt(i) ?: return@buildList)
        i++
        if (punct(i, "(")) i = partner(i) + 1
        if (punct(i, "{")) i = partner(i) + 1
        if (!punct(i, ",")) return@buildList
        i++
    }
}

/**
 * Kotlin: classes (including `enum`/`data`/`value`/`sealed`/`inner`/
 * `annotation class`, `data object`, `sealed`/`fun interface`), objects,
 * typealiases, enum entries, and functions and properties after any type
 * parameters, annotations (`@site:A`, `@site : A`, `@[A B]`) and receiver
 * (`List<() -> Unit>.name`, `(A).name`, `A?.name`), plus destructured
 * `val (a, b)` names. `::class` and `.class` member references are skipped.
 */
private class KotlinDeclarations(private val path: String, private val t: SourceTokens) {
    private val found = mutableListOf<Declaration>()

    fun scan(): List<Declaration> {
        var i = 0
        while (i < t.size) {
            val word = t.word(i)
            val second = t.word(i + 1)
            val kind = when {
                word == null || t.punct(i - 1, ".") || t.punct(i - 1, "::") -> null
                second != null && second in COMPOUND_KINDS[word].orEmpty() -> "$word $second"
                word in SIMPLE_KINDS -> word
                else -> null
            }
            if (kind == null) {
                i++
                continue
            }
            val nameAt = i + if (' ' in kind) 2 else 1
            if (kind in CALLABLE_KINDS) {
                callableNames(nameAt, destructuring = kind != "fun").forEach { declare(kind, it) }
            } else {
                t.identifierAt(nameAt)?.let { name ->
                    declare(kind, name)
                    if (kind == "enum class") {
                        t.typeBody(nameAt + 1, SIMPLE_KINDS)?.let { body -> t.enumEntries(body).forEach { declare("entry", it) } }
                    }
                }
            }
            i = nameAt
        }
        return found
    }

    private fun declare(kind: String, name: String) {
        found += Declaration(path, kind, name)
    }

    private fun callableNames(start: Int, destructuring: Boolean): List<String> {
        var i = start
        if (t.punct(i, "<")) i = t.angleGroupEnd(i) ?: return emptyList()
        i = t.skipAnnotations(i) ?: return emptyList()
        if (destructuring && t.punct(i, "(") && !continuesReceiver(t.partner(i) + 1)) return destructuredNames(i)
        while (true) {
            val segmentEnd = when {
                t.punct(i, "(") -> t.partner(i) + 1
                t.identifierAt(i) == null -> return emptyList()
                t.punct(i + 1, "<") -> t.angleGroupEnd(i + 1) ?: return emptyList()
                else -> i + 1
            }
            if (!continuesReceiver(segmentEnd)) return listOfNotNull(t.identifierAt(i))
            i = afterNullable(segmentEnd) + 1
        }
    }

    private fun afterNullable(index: Int): Int {
        var i = index
        while (t.punct(i, "?")) i++
        return i
    }

    /** A receiver segment is followed by `.` (after any nullable `?`). */
    private fun continuesReceiver(index: Int): Boolean = t.punct(afterNullable(index), ".")

    /** `val (a, b: T, _)`: the identifier opening each top-level element. */
    private fun destructuredNames(open: Int): List<String> = buildList {
        val close = t.partner(open)
        var elementStart = true
        var i = open + 1
        while (i < close) {
            if (elementStart) t.identifierAt(i)?.takeIf { it != "_" }?.let(::add)
            elementStart = t.punct(i, ",")
            i = if (t.isOpener(i)) t.partner(i) + 1 else i + 1
        }
    }

    companion object {
        val COMPOUND_KINDS = mapOf(
            "enum" to setOf("class"),
            "data" to setOf("class", "object"),
            "value" to setOf("class"),
            "sealed" to setOf("class", "interface"),
            "inner" to setOf("class"),
            "annotation" to setOf("class"),
            "fun" to setOf("interface"),
        )
        val SIMPLE_KINDS = setOf("class", "object", "interface", "typealias", "fun", "val", "var")
        val CALLABLE_KINDS = setOf("fun", "val", "var")
    }
}

/**
 * Swift: `enum`/`struct`/`class`/`actor`/`protocol`/`func`/`typealias`
 * names, `class`/`static func`, enum `case` lists (only directly in an enum
 * body, so `switch` cases never count), and `let`/`var` bindings including
 * tuple patterns (`let(a, (b: c))`, spaced or not) and every comma-separated
 * sibling binding of a statement. A conditional binding (`if let`, `guard`,
 * `while`, `case`, `for`, or after a condition comma) binds only its first
 * pattern, since later commas separate conditions.
 */
private class SwiftDeclarations(private val path: String, private val t: SourceTokens) {
    private val found = mutableListOf<Declaration>()

    fun scan(): List<Declaration> {
        var i = 0
        while (i < t.size) {
            val word = t.word(i)
            if (word == null || t.punct(t.previousSignificant(i), ".")) {
                i++
                continue
            }
            val nextAt = t.nextSignificant(i + 1)
            val next = t.word(nextAt)
            val modifier = word == "class" || word == "static"
            val kindEnd = when {
                modifier && (next == "func" || next in BINDING_KINDS) -> nextAt
                word == "class" && next in CLASS_MEMBER_KEYWORDS -> -1
                word in TYPE_KINDS || word in BINDING_KINDS -> i
                else -> -1
            }
            if (kindEnd < 0) {
                i++
                continue
            }
            val kind = if (kindEnd == i) word else "$word $next"
            val nameAt = t.nextSignificant(kindEnd + 1)
            if (kind.substringAfterLast(' ') in BINDING_KINDS) {
                bindingNames(keywordStart = i, patternAt = nameAt).forEach { declare(kind, it) }
            } else {
                t.identifierAt(nameAt)?.let { name ->
                    declare(kind, name)
                    if (kind == "enum") t.typeBody(nameAt + 1, emptySet())?.let(::enumCases)
                }
            }
            i = kindEnd + 1
        }
        return found
    }

    private fun declare(kind: String, name: String) {
        found += Declaration(path, kind, name)
    }

    private class Pattern(val names: List<String>, val end: Int)

    /** An identifier, `_`, or a (possibly labelled, nested) tuple pattern; labels are the names before `:`. */
    private fun pattern(at: Int): Pattern? {
        if (t.punct(at, "(")) {
            val close = t.partner(at)
            val names = (at + 1 until close)
                .filter { t.identifierAt(it) != null && !t.punct(t.nextSignificant(it + 1), ":") }
                .mapNotNull { index -> t.identifierAt(index)?.takeIf { it != "_" } }
            return Pattern(names, close + 1)
        }
        val name = t.identifierAt(at) ?: return null
        return Pattern(listOfNotNull(name.takeIf { it != "_" }), at + 1)
    }

    private fun bindingNames(keywordStart: Int, patternAt: Int): List<String> {
        val first = pattern(patternAt) ?: return emptyList()
        val names = first.names.toMutableList()
        val previous = t.previousSignificant(keywordStart)
        if (t.punct(previous, ",") || t.word(previous) in CONDITIONAL_INTRODUCERS) return names
        var end = first.end
        while (true) {
            val sibling = nextBinding(end) ?: break
            val pattern = pattern(sibling) ?: break
            val separator = t[t.nextSignificant(pattern.end)]
            if (separator == null || separator.kind != TokenKind.PUNCT || separator.text !in BINDING_SEPARATORS) break
            names += pattern.names
            end = pattern.end
        }
        return names
    }

    /**
     * The start of the next comma-separated binding of the statement, skipping
     * initializers, type annotations, bracket groups and adjacent generic
     * arguments. A newline ends the statement unless the next line starts with
     * `,` or the line ended in `=` or `:`.
     */
    private fun nextBinding(start: Int): Int? {
        var i = start
        var previous: Token? = null
        while (i < t.size) {
            val token = t[i]!!
            when {
                token.kind == TokenKind.NEWLINE -> {
                    val continued = t.punct(t.nextSignificant(i), ",") ||
                        previous?.kind == TokenKind.PUNCT && previous.text in LINE_CONTINUATIONS
                    if (!continued) return null
                    i++
                    continue
                }
                token.isPunct(",") -> return t.nextSignificant(i + 1)
                token.isPunct(";") || token.kind == TokenKind.PUNCT && token.text in CLOSERS -> return null
                t.isOpener(i) -> {
                    i = t.partner(i)
                }
                token.isPunct("<") && t.adjacentToPrevious(i) -> {
                    t.angleGroupEnd(i)?.let { i = it - 1 }
                }
            }
            previous = t[i]
            i++
        }
        return null
    }

    private fun enumCases(open: Int) {
        val close = t.partner(open)
        var i = open + 1
        while (i < close) {
            i = when {
                t.isOpener(i) -> t.partner(i) + 1
                t.word(i) == "case" && !t.punct(t.previousSignificant(i), ".") -> caseList(i + 1, close)
                else -> i + 1
            }
        }
    }

    /** `case a, b(Payload), c = raw`: declares each case and returns the index after the list. */
    private fun caseList(start: Int, close: Int): Int {
        var i = t.nextSignificant(start)
        while (i < close) {
            declare("case", t.identifierAt(i) ?: break)
            i = t.nextSignificant(i + 1)
            if (t.punct(i, "(")) i = t.nextSignificant(t.partner(i) + 1)
            if (t.punct(i, "=")) i = rawValueEnd(i + 1, close)
            if (!t.punct(i, ",")) break
            i = t.nextSignificant(i + 1)
        }
        return maxOf(i, start)
    }

    private fun rawValueEnd(start: Int, close: Int): Int {
        var i = start
        while (i < close) {
            val token = t[i]!!
            when {
                token.isPunct(",") || token.isPunct(";") || token.kind == TokenKind.NEWLINE -> return i
                t.isOpener(i) -> i = t.partner(i) + 1
                else -> i++
            }
        }
        return i
    }

    companion object {
        val TYPE_KINDS = setOf("enum", "struct", "class", "actor", "protocol", "func", "typealias")
        val BINDING_KINDS = setOf("let", "var")
        val CLASS_MEMBER_KEYWORDS = setOf("subscript", "init", "deinit")
        val CONDITIONAL_INTRODUCERS = setOf("if", "guard", "while", "case", "for")
        val BINDING_SEPARATORS = setOf(":", "=", ",")
        val LINE_CONTINUATIONS = setOf("=", ":")
    }
}

/**
 * Java, in javac's declaration vocabulary: types (`class`, `interface`,
 * `enum`, `record`, `annotation_type`), methods with a return type (never
 * constructors) and every variable: fields, locals, parameters, record
 * components, enum constants, catch/resource/for variables, pattern bindings
 * and lambda parameters. A declarator is a name directly after a type (a type
 * name, primitive, `var`, generic type arguments, `[]` or `...`) and before
 * `=`, `;`, `,`, `)`, `:`, `[`, `(`, `->`, `&&`, `||`, `?` or `when`; two
 * adjacent identifiers occur in Java only in a declaration.
 */
private class JavaDeclarations(private val path: String, private val t: SourceTokens) {
    private val found = mutableListOf<Declaration>()
    private val typeEnds = BooleanArray(t.size)

    fun scan(): List<Declaration> {
        markTypeEnds()
        for (i in 0 until t.size) {
            typeDeclaration(i)
            val name = t.word(i)
            if (name != null && name !in KEYWORDS && name !in PRIMITIVES) {
                if (typeEnds.getOrElse(i - 1) { false } && followsDeclarator(i + 1)) {
                    val method = t.punct(i + 1, "(")
                    declare(if (method) "method" else "variable", name)
                    if (!method) siblingDeclarators(i + 1)
                } else if (t.punct(i + 1, "->") && !t.punct(i - 1, ".") && !inCaseLabel(i)) {
                    declare("variable", name)
                }
            }
            if (t.punct(i, "(") && t.punct(t.partner(i) + 1, "->")) lambdaParameters(i)
        }
        return found
    }

    private fun declare(kind: String, name: String) {
        found += Declaration(path, kind, name)
    }

    private fun typeDeclaration(i: Int) {
        val word = t.word(i) ?: return
        if (t.punct(i - 1, ".")) return
        val kind = when {
            word == "interface" && t.punct(i - 1, "@") -> "annotation_type"
            word == "class" || word == "interface" || word == "enum" -> word
            word == "record" && t.word(i + 1) != null && (t.punct(i + 2, "(") || t.punct(i + 2, "<")) -> word
            else -> return
        }
        val name = t.word(i + 1) ?: return
        declare(kind, name)
        if (kind == "enum") t.typeBody(i + 2, emptySet())?.let { body -> t.enumEntries(body).forEach { declare("variable", it) } }
    }

    private fun isTypeName(index: Int): Boolean = t.word(index)?.let { it !in KEYWORDS } == true

    /** Marks the tokens that can end a type: names, primitives, `var`, closing `>` of type arguments, `[]`, `...`. */
    private fun markTypeEnds() {
        for (i in 0 until t.size) if (isTypeName(i)) typeEnds[i] = true
        for (i in 1 until t.size) {
            if (t.punct(i, "<") && isTypeName(i - 1)) typeArgumentsEnd(i)?.let { typeEnds[it - 1] = true }
        }
        var i = 1
        while (i < t.size) {
            if (typeEnds[i - 1] && t.punct(i, "@")) {
                var j = i
                while (t.punct(j, "@")) j = annotationEnd(j) ?: break
                if (t.punct(j, "...")) {
                    typeEnds[j] = true
                    i = j + 1
                    continue
                }
                if (t.punct(j, "[") && t.punct(j + 1, "]")) {
                    typeEnds[j + 1] = true
                    i = j + 2
                    continue
                }
            }
            if (t.punct(i, "...") && typeEnds[i - 1]) typeEnds[i] = true
            if (t.punct(i, "]") && t.punct(i - 1, "[") && typeEnds.getOrElse(i - 2) { false }) typeEnds[i] = true
            i++
        }
    }

    /** The index after a Java type-use annotation `@pkg.Ann(...)` starting at [atIndex], or null if malformed. */
    private fun annotationEnd(atIndex: Int): Int? {
        if (!t.punct(atIndex, "@")) return null
        var i = atIndex + 1
        if (t[i]?.kind != TokenKind.IDENTIFIER) return null
        i++
        while (t.punct(i, ".") && t[i + 1]?.kind == TokenKind.IDENTIFIER) i += 2
        if (t.punct(i, "(")) i = t.partner(i) + 1
        return i
    }

    /** The index after the `>` closing type arguments at [open]; null when any token cannot occur in a type. */
    private fun typeArgumentsEnd(open: Int): Int? {
        var depth = 0
        var i = open
        while (i < t.size) {
            val token = t[i]!!
            when {
                token.isPunct("<") -> {
                    depth++
                    i++
                }
                token.isPunct(">") -> {
                    if (--depth == 0) return i + 1
                    i++
                }
                token.isPunct("@") -> i = annotationEnd(i) ?: return null
                token.kind == TokenKind.IDENTIFIER -> i++
                token.kind == TokenKind.PUNCT && token.text in TYPE_ARGUMENT_PUNCT -> i++
                else -> return null
            }
        }
        return null
    }

    private fun followsDeclarator(index: Int): Boolean {
        val token = t[index] ?: return false
        return token.kind == TokenKind.PUNCT && token.text in DECLARATOR_FOLLOWERS || token.isWord("when")
    }

    /** `int a = 1, b, c[] = {}`: the further declarators of one declaration, up to its `;` or enclosing closer. */
    private fun siblingDeclarators(start: Int) {
        var i = start
        while (i < t.size) {
            val token = t[i]!!
            when {
                token.isPunct(";") || token.kind == TokenKind.PUNCT && token.text in CLOSERS -> return
                t.isOpener(i) -> i = t.partner(i)
                token.isPunct(",") -> {
                    val name = t.word(i + 1)
                    val next = t[i + 2]
                    if (name != null && name !in KEYWORDS && next != null && next.kind == TokenKind.PUNCT && next.text in SIBLING_FOLLOWERS) {
                        declare("variable", name)
                    }
                }
            }
            i++
        }
    }

    /** `(a, b) -> ...`: implicitly typed lambda parameters (typed ones are ordinary declarators). */
    private fun lambdaParameters(open: Int) {
        val close = t.partner(open)
        var i = open + 1
        while (i < close) {
            val name = t.word(i)
            val elementStart = t.punct(i - 1, "(") || t.punct(i - 1, ",")
            if (name != null && name !in KEYWORDS && elementStart && (t.punct(i + 1, ",") || i + 1 == close)) declare("variable", name)
            i = if (t.isOpener(i)) t.partner(i) + 1 else i + 1
        }
    }

    /** `case A, B -> ...` labels are constants, not lambda parameters. */
    private fun inCaseLabel(index: Int): Boolean {
        var i = index - 1
        while (i >= 0 && (t[i]!!.kind == TokenKind.IDENTIFIER && t.word(i) != "case" || t.punct(i, ",") || t.punct(i, "."))) i--
        return t.word(i) == "case"
    }

    companion object {
        /** Reserved words and the contextual words that never name a type; primitives and `var` can end a type. */
        val KEYWORDS = setOf(
            "abstract", "assert", "break", "case", "catch", "class", "const", "continue", "default", "do", "else",
            "enum", "extends", "final", "finally", "for", "goto", "if", "implements", "import", "instanceof",
            "interface", "native", "new", "package", "private", "protected", "public", "return", "static",
            "strictfp", "super", "switch", "synchronized", "this", "throw", "throws", "transient", "try", "volatile",
            "while", "true", "false", "null", "yield", "record", "sealed", "permits", "non", "when", "module",
            "open", "requires", "transitive", "exports", "opens", "to", "uses", "provides", "with",
        )
        val PRIMITIVES = setOf("boolean", "byte", "char", "short", "int", "long", "float", "double", "void", "var")
        val TYPE_ARGUMENT_PUNCT = setOf(".", ",", "?", "&", "[", "]", "@")
        val DECLARATOR_FOLLOWERS = setOf("=", ";", ",", ")", ":", "[", "(", "->", "&&", "||", "?")
        val SIBLING_FOLLOWERS = setOf("=", ",", ";", "[")
    }
}
