package bg.openwallet.integration.disabledcapabilities

import java.nio.file.Files
import java.nio.file.Path

/** The source language whose literal and comment grammar [code] applies. */
internal enum class SourceLanguage { KOTLIN, JAVA, GROOVY, SWIFT }

internal fun languageOf(fileName: String): SourceLanguage = when {
    fileName.endsWith(".java") -> SourceLanguage.JAVA
    fileName.endsWith(".swift") -> SourceLanguage.SWIFT
    fileName.endsWith(".groovy") || fileName.endsWith(".gradle") -> SourceLanguage.GROOVY
    else -> SourceLanguage.KOTLIN
}

/**
 * The deepest nesting the lexer (string templates and interpolations) and the
 * token scanners (brackets) follow. Both keep explicit stacks rather than
 * recursing, and deeper input fails closed with `SOURCE_NESTING_TOO_DEEP`.
 */
internal const val MAX_SOURCE_NESTING = 256

/** Mirrors final-review's comment-stripping code(path) helper while preserving string literals. */
internal fun code(path: Path): String = code(Files.readString(path), languageOf(path.fileName.toString()))

/**
 * Strips comments while preserving string literals, using the literal and
 * comment grammar of [language] (see [SourceLexer]). A block comment becomes
 * one space plus its newlines and a line comment disappears, so line numbers
 * survive. With [maskStrings] each literal content character becomes a space
 * (newlines kept), so offsets stay aligned with the unmasked result while code
 * inside templates and interpolations is kept.
 */
internal fun code(
    source: String,
    language: SourceLanguage = SourceLanguage.KOTLIN,
    maskStrings: Boolean = false,
): String {
    val input = prepareSource(source, language)
    val out = StringBuilder(input.length)
    SourceLexer(input, language) { kind, start, end ->
        when (kind) {
            PieceKind.TEXT ->
                if (maskStrings) {
                    (start until end).forEach { out.append(if (input[it] == '\n') '\n' else ' ') }
                } else {
                    out.append(input, start, end)
                }
            PieceKind.BLOCK_COMMENT -> out.append(' ').append("\n".repeat((start until end).count { input[it] == '\n' }))
            PieceKind.LINE_COMMENT -> Unit
            else -> out.append(input, start, end)
        }
    }.run()
    return out.toString()
}

/**
 * Normalises CRLF to LF and refuses any remaining bare carriage return. The
 * lexer ends `//` comments and single-line literals only at `\n`, while
 * javac/kotlinc also end a line at a lone `\r`; a bare `\r` would let real
 * code hide inside what the lexer reads as a comment.
 */
internal fun normalizeLineEndings(source: String): String {
    val normalized = source.replace("\r\n", "\n")
    prove('\r' !in normalized, "SOURCE_BARE_CARRIAGE_RETURN")
    return normalized
}

/** Decodes backslash-u escapes (one or more `u`, four hex digits) that are not themselves escaped. */
internal fun decodeUnicodeEscapes(source: String): String {
    val out = StringBuilder(source.length)
    var i = 0
    val n = source.length
    while (i < n) {
        if (source[i] != '\\') {
            out.append(source[i])
            i++
            continue
        }
        var k = i
        while (k < n && source[k] == '\\') k++
        val backslashes = k - i
        // Escaped pairs are copied verbatim; only an odd trailing backslash may start an escape.
        repeat(backslashes - backslashes % 2) { out.append('\\') }
        i += backslashes - backslashes % 2
        if (backslashes % 2 == 1) {
            var j = i + 1
            while (j < n && source[j] == 'u') j++
            val hex = if (j > i + 1 && j + 4 <= n) source.substring(j, j + 4) else ""
            if (hex.length == 4 && hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
                out.append(hex.toInt(16).toChar())
                i = j + 4
            } else {
                out.append('\\')
                i++
            }
        }
    }
    return out.toString()
}

/** Java unicode escapes are decoded first, as javac does; every language gets LF line endings. */
private fun prepareSource(source: String, language: SourceLanguage): String =
    normalizeLineEndings(if (language == SourceLanguage.JAVA) decodeUnicodeEscapes(source) else source)

/** A contiguous lexical piece of a prepared source, reported by [SourceLexer] in source order. */
internal enum class PieceKind {
    CODE,
    /** A backticked Kotlin/Swift identifier, backticks included. */
    BACKTICK,
    /** A literal opener: quotes plus any `$$`/`#` prefix. */
    LITERAL_OPEN,
    /** Literal content, including escape sequences. */
    TEXT,
    LITERAL_CLOSE,
    /** `${`, `$${`, `\(` or `\#(`: the start of nested code inside a literal. */
    TEMPLATE_OPEN,
    /** The `}` or `)` that ends a template or interpolation. */
    TEMPLATE_CLOSE,
    BLOCK_COMMENT,
    LINE_COMMENT,
}

/**
 * An iterative lexer that reports [PieceKind] ranges covering the whole input,
 * using the literal and comment grammar of [language]:
 *
 * - KOTLIN: nested block comments, `${ }` templates in `"` and `"""`, and
 *   multi-dollar literals (`$$"..."`), where a template opens only after at
 *   least as many `$` as the literal's prefix.
 * - JAVA: block comments do not nest; no templates (unicode escapes are
 *   decoded by the caller).
 * - GROOVY: block comments do not nest; single-quoted and triple-single-quoted
 *   strings have no templates, while `"..."`/`"""..."""` carry `${ }` templates.
 * - SWIFT: nested block comments, `\( )` interpolation, `#"..."#` raw literals
 *   (interpolated by `\#( )`) and `#/.../#` regex literals.
 *
 * A template or interpolation is lexed as nested code with its own bracket
 * depth, so a literal or comment opener inside it can never desynchronise the
 * lexer and swallow real code. Nesting is an explicit frame stack bounded by
 * [MAX_SOURCE_NESTING]. [unterminated] records a literal, comment or quoted
 * identifier still open at its line end or at the end of input.
 */
internal class SourceLexer(
    private val s: String,
    private val language: SourceLanguage,
    private val sink: (PieceKind, Int, Int) -> Unit,
) {
    private sealed interface Frame

    /** Code at top level ([closer] null) or inside a template or interpolation that [closer] ends. */
    private class CodeFrame(val closer: Char?) : Frame {
        val opener = if (closer == ')') '(' else '{'
        var depth = 0
        var allowsRegex = true
        var lastWasOperand = false
    }

    private class QuotedFrame(val triple: Boolean, val dollars: Int, val escapes: Boolean) : Frame

    private class SwiftRawFrame(val terminator: String, val interpolation: String, val triple: Boolean) : Frame

    private val n = s.length
    private val nestedComments = language == SourceLanguage.KOTLIN || language == SourceLanguage.SWIFT
    private val dollarTemplates = language == SourceLanguage.KOTLIN || language == SourceLanguage.GROOVY
    private val backtickIdentifiers = language == SourceLanguage.KOTLIN || language == SourceLanguage.SWIFT
    private val frames = ArrayDeque<Frame>()
    private var pendingKind: PieceKind? = null
    private var pendingStart = 0
    private var pendingEnd = 0

    var unterminated: String? = null
        private set

    fun run(): SourceLexer {
        push(CodeFrame(closer = null))
        var i = 0
        while (i < n) {
            i = when (val frame = frames.last()) {
                is CodeFrame -> code(frame, i)
                is QuotedFrame -> quoted(frame, i)
                is SwiftRawFrame -> swiftRaw(frame, i)
            }
        }
        if (frames.size > 1) markUnterminated("literal or template open at end of input")
        flush()
        return this
    }

    private fun push(frame: Frame) {
        if (frames.size >= MAX_SOURCE_NESTING) throw ProofFailure("SOURCE_NESTING_TOO_DEEP limit=$MAX_SOURCE_NESTING")
        frames.addLast(frame)
    }

    /** Reports a piece, merging adjacent CODE or TEXT runs into one. */
    private fun emit(kind: PieceKind, start: Int, end: Int) {
        if (start >= end) return
        val mergeable = kind == PieceKind.CODE || kind == PieceKind.TEXT
        if (mergeable && kind == pendingKind && start == pendingEnd) {
            pendingEnd = end
            return
        }
        flush()
        pendingKind = kind
        pendingStart = start
        pendingEnd = end
    }

    private fun flush() {
        pendingKind?.let { sink(it, pendingStart, pendingEnd) }
        pendingKind = null
    }

    private fun markUnterminated(reason: String) {
        if (unterminated == null) unterminated = reason
    }

    private fun runEnd(start: Int, ch: Char): Int {
        var i = start
        while (i < n && s[i] == ch) i++
        return i
    }

    private fun code(frame: CodeFrame, i: Int): Int {
        val c = s[i]
        if (language == SourceLanguage.KOTLIN && c == '$') {
            val quote = runEnd(i, '$')
            if (quote < n && s[quote] == '"') return openQuoted(i, quote, dollars = quote - i)
        }
        if (language == SourceLanguage.SWIFT && c == '#') {
            val after = runEnd(i, '#')
            if (after < n && s[after] == '"') {
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return openSwiftRaw(i, hashes = after - i)
            }
            if (after < n && s[after] == '/') {
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return swiftRegex(i, hashes = after - i)
            }
        }
        when {
            c == '"' -> {
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return openQuoted(i, i, dollars = 1)
            }
            c == '\'' && language != SourceLanguage.SWIFT -> {
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return singleQuoted(i)
            }
            c == '`' && backtickIdentifiers -> {
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return backtick(i)
            }
            s.startsWith("//", i) -> return lineComment(i)
            s.startsWith("/*", i) -> {
                val end = blockComment(i)
                if (s.indexOf('\n', i) in i until end) {
                    frame.allowsRegex = true
                    frame.lastWasOperand = false
                }
                return end
            }
        }
        if (language == SourceLanguage.SWIFT && c == '/' && frame.allowsRegex) {
            val regexEnd = swiftBareRegexEnd(i)
            if (regexEnd != null) {
                emit(PieceKind.LITERAL_OPEN, i, i + 1)
                emit(PieceKind.TEXT, i + 1, regexEnd - 1)
                emit(PieceKind.LITERAL_CLOSE, regexEnd - 1, regexEnd)
                frame.allowsRegex = false
                frame.lastWasOperand = true
                return regexEnd
            }
        }
        if (frame.closer != null) {
            if (c == frame.closer && frame.depth == 0) {
                emit(PieceKind.TEMPLATE_CLOSE, i, i + 1)
                frames.removeLast()
                return i + 1
            }
            if (c == frame.opener) frame.depth++ else if (c == frame.closer) frame.depth--
        }
        if (language == SourceLanguage.SWIFT) {
            if (c.isLetter() || c == '_') {
                var j = i + 1
                while (j < n && (s[j].isLetterOrDigit() || s[j] == '_')) j++
                val isPrefixKw = s.substring(i, j) in SWIFT_REGEX_PREFIX_KEYWORDS
                frame.allowsRegex = isPrefixKw
                frame.lastWasOperand = !isPrefixKw
                emit(PieceKind.CODE, i, j)
                return j
            }
            when (c) {
                '\n' -> {
                    frame.allowsRegex = true
                    frame.lastWasOperand = false
                }
                ' ', '\t', '\r' -> {
                    frame.lastWasOperand = false
                }
                in '0'..'9' -> {
                    frame.allowsRegex = false
                    frame.lastWasOperand = true
                }
                ')', ']', '}' -> {
                    frame.allowsRegex = false
                    frame.lastWasOperand = true
                }
                '.' -> {
                    frame.allowsRegex = false
                    frame.lastWasOperand = false
                }
                '?', '!' -> {
                    if (frame.lastWasOperand) {
                        frame.allowsRegex = false
                        frame.lastWasOperand = true
                    } else {
                        frame.allowsRegex = true
                        frame.lastWasOperand = false
                    }
                }
                else -> {
                    frame.allowsRegex = true
                    frame.lastWasOperand = false
                }
            }
        }
        emit(PieceKind.CODE, i, i + 1)
        return i + 1
    }

    /**
     * Swift SE-0354 bare-slash regex literal `/.../`: single-line, no leading or trailing unescaped
     * horizontal whitespace, balanced unescaped parentheses outside character classes, handles
     * escapes (`\/`, `\(`, `\)`, `\\`) and unescaped `/` inside `[...]` character classes. Returns
     * the offset immediately after the closing `/`, or null if this `/` is not a valid bare regex
     * literal (e.g. operator reference `reduce(16, /)/2`).
     */
    private fun swiftBareRegexEnd(start: Int): Int? {
        var i = start + 1
        if (i >= n) return null
        val first = s[i]
        if (first == ' ' || first == '\t' || first == '\n' || first == '\r' || first == '/' || first == '*') return null
        var charClassDepth = 0
        var parenDepth = 0
        var lastWasEscaped = false
        while (i < n) {
            val ch = s[i]
            if (ch == '\n' || ch == '\r') return null
            if (ch == '\\') {
                if (i + 1 >= n || s[i + 1] == '\n' || s[i + 1] == '\r') return null
                lastWasEscaped = true
                i += 2
                continue
            }
            if (ch == '[') {
                charClassDepth++
                lastWasEscaped = false
                i++
                continue
            }
            if (ch == ']' && charClassDepth > 0) {
                charClassDepth--
                lastWasEscaped = false
                i++
                continue
            }
            if (charClassDepth == 0) {
                if (ch == '(') {
                    parenDepth++
                    lastWasEscaped = false
                    i++
                    continue
                }
                if (ch == ')') {
                    if (parenDepth == 0) return null
                    parenDepth--
                    lastWasEscaped = false
                    i++
                    continue
                }
                if (ch == '/') {
                    if (parenDepth != 0) return null
                    if (!lastWasEscaped && (s[i - 1] == ' ' || s[i - 1] == '\t')) return null
                    return i + 1
                }
            }
            lastWasEscaped = false
            i++
        }
        return null
    }

    companion object {
        private val SWIFT_REGEX_PREFIX_KEYWORDS = setOf(
            "return", "throw", "case", "in", "try", "await", "where", "if",
            "guard", "while", "else", "repeat", "do", "switch", "is", "as", "yield",
        )
    }

    private fun openQuoted(prefixStart: Int, quote: Int, dollars: Int): Int {
        val triple = s.startsWith("\"\"\"", quote)
        val end = quote + if (triple) 3 else 1
        emit(PieceKind.LITERAL_OPEN, prefixStart, end)
        push(QuotedFrame(triple, dollars, escapes = !(triple && language == SourceLanguage.KOTLIN)))
        return end
    }

    private fun quoted(frame: QuotedFrame, i: Int): Int {
        val ch = s[i]
        if (frame.triple && s.startsWith("\"\"\"", i)) {
            // Kotlin raw strings end at the LAST quote of a run; the extra quotes are content.
            val end = if (language == SourceLanguage.KOTLIN) runEnd(i + 3, '"') else i + 3
            emit(PieceKind.TEXT, i, end - 3)
            return close(end - 3, end)
        }
        if (!frame.triple && ch == '"') return close(i, i + 1)
        if (!frame.triple && ch == '\n') return endAtLine(i)
        if (language == SourceLanguage.SWIFT && ch == '\\' && i + 1 < n && s[i + 1] == '(') {
            return openTemplate(i, i + 2, closer = ')')
        }
        if (frame.escapes && ch == '\\' && i + 1 < n) {
            emit(PieceKind.TEXT, i, i + 2)
            return i + 2
        }
        if (dollarTemplates && ch == '$') {
            val brace = runEnd(i, '$')
            if (brace - i >= frame.dollars && brace < n && s[brace] == '{') return openTemplate(i, brace + 1, closer = '}')
            emit(PieceKind.TEXT, i, brace)
            return brace
        }
        emit(PieceKind.TEXT, i, i + 1)
        return i + 1
    }

    private fun openSwiftRaw(start: Int, hashes: Int): Int {
        val delimiter = "#".repeat(hashes)
        val quoteAt = start + hashes
        val triple = s.startsWith("\"\"\"", quoteAt)
        val quote = if (triple) "\"\"\"" else "\""
        emit(PieceKind.LITERAL_OPEN, start, quoteAt + quote.length)
        push(SwiftRawFrame(terminator = quote + delimiter, interpolation = "\\$delimiter(", triple = triple))
        return quoteAt + quote.length
    }

    private fun swiftRaw(frame: SwiftRawFrame, i: Int): Int {
        if (s.startsWith(frame.terminator, i)) return close(i, i + frame.terminator.length)
        if (!frame.triple && s[i] == '\n') return endAtLine(i)
        if (s.startsWith(frame.interpolation, i)) return openTemplate(i, i + frame.interpolation.length, closer = ')')
        emit(PieceKind.TEXT, i, i + 1)
        return i + 1
    }

    private fun openTemplate(start: Int, end: Int, closer: Char): Int {
        emit(PieceKind.TEMPLATE_OPEN, start, end)
        push(CodeFrame(closer))
        return end
    }

    private fun close(start: Int, end: Int): Int {
        emit(PieceKind.LITERAL_CLOSE, start, end)
        frames.removeLast()
        return end
    }

    /** A single-line literal reached its line end: the literal is unterminated and the newline stays code. */
    private fun endAtLine(i: Int): Int {
        markUnterminated("literal open at line end")
        frames.removeLast()
        emit(PieceKind.CODE, i, i + 1)
        return i + 1
    }

    /** A Kotlin/Java char literal, or a Groovy single- or triple-single-quoted string (no templates). */
    private fun singleQuoted(start: Int): Int {
        val quote = if (language == SourceLanguage.GROOVY && s.startsWith("'''", start)) "'''" else "'"
        emit(PieceKind.LITERAL_OPEN, start, start + quote.length)
        var i = start + quote.length
        while (i < n) {
            when {
                s.startsWith(quote, i) -> {
                    emit(PieceKind.LITERAL_CLOSE, i, i + quote.length)
                    return i + quote.length
                }
                quote.length == 1 && s[i] == '\n' -> {
                    markUnterminated("literal open at line end")
                    emit(PieceKind.CODE, i, i + 1)
                    return i + 1
                }
                s[i] == '\\' && i + 1 < n -> {
                    emit(PieceKind.TEXT, i, i + 2)
                    i += 2
                }
                else -> {
                    emit(PieceKind.TEXT, i, i + 1)
                    i++
                }
            }
        }
        markUnterminated("literal open at end of input")
        return i
    }

    /** A Swift extended regex literal `#/.../#` or `##/.../##` (single-line or multi-line). */
    private fun swiftRegex(start: Int, hashes: Int): Int {
        val terminator = "/" + "#".repeat(hashes)
        emit(PieceKind.LITERAL_OPEN, start, start + hashes + 1)
        var i = start + hashes + 1
        while (i < n) {
            when {
                s.startsWith(terminator, i) -> {
                    emit(PieceKind.LITERAL_CLOSE, i, i + terminator.length)
                    return i + terminator.length
                }
                s[i] == '\\' && i + 1 < n -> {
                    emit(PieceKind.TEXT, i, i + 2)
                    i += 2
                }
                else -> {
                    emit(PieceKind.TEXT, i, i + 1)
                    i++
                }
            }
        }
        markUnterminated("regex literal open at end of input")
        return i
    }

    /** A backticked identifier runs to the next backtick; a newline first leaves it unterminated. */
    private fun backtick(start: Int): Int {
        var i = start + 1
        while (i < n && s[i] != '`' && s[i] != '\n') i++
        val terminated = i < n && s[i] == '`'
        if (!terminated) markUnterminated("quoted identifier open at line end")
        val end = if (i < n) i + 1 else i
        emit(PieceKind.BACKTICK, start, end)
        return end
    }

    private fun lineComment(start: Int): Int {
        val end = s.indexOf('\n', start).let { if (it < 0) n else it }
        emit(PieceKind.LINE_COMMENT, start, end)
        return end
    }

    private fun blockComment(start: Int): Int {
        var i = start + 2
        var depth = 1
        while (i < n && depth > 0) {
            when {
                nestedComments && s.startsWith("/*", i) -> {
                    depth++
                    i += 2
                }
                s.startsWith("*/", i) -> {
                    depth--
                    i += 2
                }
                else -> i++
            }
        }
        if (depth > 0) markUnterminated("block comment open at end of input")
        emit(PieceKind.BLOCK_COMMENT, start, i)
        return i
    }
}

internal enum class TokenKind { IDENTIFIER, NUMBER, LITERAL, PUNCT, NEWLINE }

/**
 * One token of [SourceTokens]. A backticked identifier is [quoted] and its
 * [text] is the name between the backticks; a literal is one opaque token.
 */
internal class Token(val kind: TokenKind, val text: String, val start: Int, val end: Int, val quoted: Boolean = false) {
    fun isPunct(symbol: String) = kind == TokenKind.PUNCT && text == symbol

    /** A plain (not backticked) identifier, the only form that can act as a keyword. */
    val isWord: Boolean get() = kind == TokenKind.IDENTIFIER && !quoted

    fun isWord(word: String) = isWord && text == word
}

/**
 * The token stream of one source: identifiers (Unicode, and backticked for
 * Kotlin/Swift), numbers, opaque literals, punctuation and (for Swift, whose
 * statements end at line breaks) newlines; comments are dropped. Template and
 * interpolation code is tokenized in place, bracketed by the `{`/`(` and
 * `}`/`)` that open and close it, so declarations inside templates are seen.
 *
 * Every `()`, `[]` and `{}` pair is matched up front with an explicit stack
 * bounded by [MAX_SOURCE_NESTING], so scanners skip a balanced group in O(1)
 * via [partner] instead of recursing. An unterminated literal, comment or
 * quoted identifier, or an unbalanced bracket, fails closed with [malformed].
 */
internal class SourceTokens private constructor(private val tokens: List<Token>, private val partners: IntArray) {
    val size: Int get() = tokens.size

    operator fun get(index: Int): Token? = tokens.getOrNull(index)

    fun punct(index: Int, symbol: String): Boolean = tokens.getOrNull(index)?.isPunct(symbol) == true

    /** The keyword-capable spelling at [index], or null unless it is a plain identifier. */
    fun word(index: Int): String? = tokens.getOrNull(index)?.takeIf { it.isWord }?.text

    /** The declared name at [index]: a plain or backticked identifier. */
    fun identifierAt(index: Int): String? = tokens.getOrNull(index)?.takeIf { it.kind == TokenKind.IDENTIFIER }?.text

    fun isOpener(index: Int): Boolean = tokens.getOrNull(index)?.let { it.kind == TokenKind.PUNCT && it.text in OPENERS } == true

    /** The index of the bracket matching the opener or closer at [index]. */
    fun partner(index: Int): Int = partners[index]

    fun nextSignificant(index: Int): Int {
        var i = index
        while (i < tokens.size && tokens[i].kind == TokenKind.NEWLINE) i++
        return i
    }

    fun previousSignificant(index: Int): Int {
        var i = index - 1
        while (i >= 0 && tokens[i].kind == TokenKind.NEWLINE) i--
        return i
    }

    /** True when the token at [index] directly follows the previous token, with no whitespace between. */
    fun adjacentToPrevious(index: Int): Boolean {
        val previous = tokens.getOrNull(index - 1) ?: return false
        return previous.kind != TokenKind.NEWLINE && previous.end == tokens[index].start
    }

    companion object {
        private val OPENERS = setOf("(", "[", "{")
        private val CLOSER_OF = mapOf("(" to ")", "[" to "]", "{" to "}")
        private val MULTI_CHAR_PUNCT = listOf("...", "->", "::", "&&", "||")

        // Swift Language Reference, Lexical Structure, identifier-head and identifier-character.
        // Read code points so supplementary-plane identifiers survive UTF-16 surrogate pairs.
        private val SWIFT_IDENTIFIER_HEAD = listOf(
            0x41..0x5A, 0x5F..0x5F, 0x61..0x7A, 0xA8..0xA8, 0xAA..0xAA, 0xAD..0xAD, 0xAF..0xAF,
            0xB2..0xB5, 0xB7..0xBA, 0xBC..0xBE, 0xC0..0xD6, 0xD8..0xF6, 0xF8..0x2FF,
            0x370..0x167F, 0x1681..0x180D, 0x180F..0x1DBF, 0x1E00..0x1FFF, 0x200B..0x200D,
            0x202A..0x202E, 0x203F..0x2040, 0x2054..0x2054, 0x2060..0x20CF, 0x2100..0x218F,
            0x2460..0x24FF, 0x2776..0x2793, 0x2C00..0x2DFF, 0x2E80..0x2FFF, 0x3004..0x3007,
            0x3021..0x302F, 0x3031..0x303F, 0x3040..0xD7FF, 0xF900..0xFD3D, 0xFD40..0xFDCF,
            0xFDF0..0xFE1F, 0xFE30..0xFE44, 0xFE47..0xFFFD,
        ) + (1..14).map { (it shl 16)..((it shl 16) + 0xFFFD) }
        private val SWIFT_IDENTIFIER_CHARACTER = SWIFT_IDENTIFIER_HEAD + listOf(
            0x30..0x39, 0x300..0x36F, 0x1DC0..0x1DFF, 0x20D0..0x20FF, 0xFE20..0xFE2F,
        )

        private fun identifierHead(language: SourceLanguage, cp: Int): Boolean = when (language) {
            SourceLanguage.SWIFT -> SWIFT_IDENTIFIER_HEAD.any { cp in it }
            SourceLanguage.JAVA -> Character.isJavaIdentifierStart(cp)
            else -> cp == '_'.code || Character.isLetter(cp)
        }

        private fun identifierPart(language: SourceLanguage, cp: Int): Boolean = when (language) {
            SourceLanguage.SWIFT -> SWIFT_IDENTIFIER_CHARACTER.any { cp in it }
            SourceLanguage.JAVA -> Character.isJavaIdentifierPart(cp)
            else -> cp == '_'.code || Character.isLetterOrDigit(cp)
        }

        /**
         * Tokenizes [source]. [malformed] prefixes the [ProofFailure] raised for
         * an unterminated piece or unbalanced bracket (for example
         * `ANDROID_JAVA_DECLARATION_PARSE_FAILED <path>`).
         */
        fun of(source: String, language: SourceLanguage, malformed: String): SourceTokens {
            val text = prepareSource(source, language)
            val tokens = ArrayList<Token>()
            fun add(kind: TokenKind, start: Int, end: Int, value: String = text.substring(start, end), quoted: Boolean = false) {
                tokens += Token(kind, value, start, end, quoted)
            }
            val lexer = SourceLexer(text, language) { kind, start, end ->
                when (kind) {
                    PieceKind.CODE -> tokenizeCode(text, start, end, language, ::add)
                    PieceKind.BACKTICK -> {
                        val name = text.substring(start + 1, end - 1)
                        val valid = end - start > 2 && text[end - 1] == '`' &&
                            (language != SourceLanguage.SWIFT || name.none { it == '\\' || it == '\u0000' })
                        if (valid) add(TokenKind.IDENTIFIER, start, end, name, quoted = true) else add(TokenKind.PUNCT, start, start + 1)
                    }
                    PieceKind.LITERAL_OPEN -> add(TokenKind.LITERAL, start, end)
                    PieceKind.TEMPLATE_OPEN, PieceKind.TEMPLATE_CLOSE -> add(TokenKind.PUNCT, end - 1, end)
                    PieceKind.BLOCK_COMMENT -> (start until end).filter { text[it] == '\n' }.forEach { add(TokenKind.NEWLINE, it, it + 1) }
                    PieceKind.TEXT, PieceKind.LITERAL_CLOSE, PieceKind.LINE_COMMENT -> Unit
                }
            }.run()
            lexer.unterminated?.let { throw ProofFailure("$malformed $it") }
            val kept = if (language == SourceLanguage.SWIFT) tokens else tokens.filter { it.kind != TokenKind.NEWLINE }
            return SourceTokens(kept, matchBrackets(kept, malformed))
        }

        private fun tokenizeCode(
            text: String,
            start: Int,
            end: Int,
            language: SourceLanguage,
            add: (TokenKind, Int, Int, String, Boolean) -> Unit,
        ) {
            fun token(kind: TokenKind, from: Int, to: Int) = add(kind, from, to, text.substring(from, to), false)
            var i = start
            while (i < end) {
                val c = text[i]
                val cp = text.codePointAt(i)
                when {
                    c == '\n' -> {
                        token(TokenKind.NEWLINE, i, i + 1)
                        i++
                    }
                    c.isWhitespace() -> i++
                    identifierHead(language, cp) -> {
                        var j = i + Character.charCount(cp)
                        while (j < end && identifierPart(language, text.codePointAt(j))) j += Character.charCount(text.codePointAt(j))
                        token(TokenKind.IDENTIFIER, i, j)
                        i = j
                    }
                    c in '0'..'9' -> {
                        var j = i + 1
                        while (j < end && (text[j].isLetterOrDigit() || text[j] == '_' ||
                                (text[j] == '.' && j + 1 < end && text[j + 1] in '0'..'9'))
                        ) j++
                        token(TokenKind.NUMBER, i, j)
                        i = j
                    }
                    else -> {
                        val symbol = MULTI_CHAR_PUNCT.firstOrNull { text.startsWith(it, i) && i + it.length <= end }
                        val j = i + (symbol?.length ?: Character.charCount(cp))
                        token(TokenKind.PUNCT, i, j)
                        i = j
                    }
                }
            }
        }

        private fun matchBrackets(tokens: List<Token>, malformed: String): IntArray {
            val partners = IntArray(tokens.size) { -1 }
            val open = ArrayDeque<Int>()
            for ((index, token) in tokens.withIndex()) {
                if (token.kind != TokenKind.PUNCT) continue
                when (token.text) {
                    "(", "[", "{" -> {
                        if (open.size >= MAX_SOURCE_NESTING) {
                            throw ProofFailure("SOURCE_NESTING_TOO_DEEP limit=$MAX_SOURCE_NESTING $malformed")
                        }
                        open.addLast(index)
                    }
                    ")", "]", "}" -> {
                        val opener = open.removeLastOrNull()
                            ?: throw ProofFailure("$malformed unmatched '${token.text}' at offset ${token.start}")
                        if (CLOSER_OF.getValue(tokens[opener].text) != token.text) {
                            throw ProofFailure("$malformed '${tokens[opener].text}' closed by '${token.text}' at offset ${token.start}")
                        }
                        partners[opener] = index
                        partners[index] = opener
                    }
                }
            }
            open.lastOrNull()?.let { throw ProofFailure("$malformed unclosed '${tokens[it].text}' at offset ${tokens[it].start}") }
            return partners
        }
    }
}
