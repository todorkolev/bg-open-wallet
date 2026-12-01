package bg.openwallet.androidwallet

/**
 * Deterministic transliteration and English UI projection for Bulgarian Cyrillic
 * credential claims per the Bulgarian Transliteration Act (Закон за транслитерацията),
 * while preserving the source Cyrillic spelling in underlying stored credentials.
 */
object BulgarianTransliteration {
    private val WORD_EXCEPTIONS = mapOf(
        "България" to "Bulgaria",
        "БЪЛГАРИЯ" to "BULGARIA",
        "българия" to "bulgaria",
    )

    private val LOWERCASE_MAP = mapOf(
        'а' to "a", 'б' to "b", 'в' to "v", 'г' to "g", 'д' to "d",
        'е' to "e", 'ж' to "zh", 'з' to "z", 'и' to "i", 'й' to "y",
        'к' to "k", 'л' to "l", 'м' to "m", 'н' to "n", 'о' to "o",
        'п' to "p", 'р' to "r", 'с' to "s", 'т' to "t", 'у' to "u",
        'ф' to "f", 'х' to "h", 'ц' to "ts", 'ч' to "ch", 'ш' to "sh",
        'щ' to "sht", 'ъ' to "a", 'ь' to "y", 'ю' to "yu", 'я' to "ya",
    )

    /**
     * Projects a Bulgarian Cyrillic claim value for display in the English UI,
     * applying structured translations for known civic institutions/addresses and
     * official Bulgarian Transliteration Act rules for personal names and places.
     */
    fun projectForEnglish(claimId: String, value: String): String {
        if (value.none { it in '\u0400'..'\u04FF' }) return value
        return when (claimId) {
            "issuing_authority" -> projectAuthority(value)
            "resident_address" -> projectAddress(value)
            else -> transliterate(value)
        }
    }

    /** Transliterates Bulgarian Cyrillic text according to the Bulgarian Transliteration Act. */
    fun transliterate(input: String): String {
        if (input.none { it in '\u0400'..'\u04FF' }) return input
        val out = StringBuilder(input.length)
        var i = 0
        while (i < input.length) {
            val ch = input[i]
            if (isCyrillicLetter(ch)) {
                val start = i
                while (i < input.length && isCyrillicLetter(input[i])) i++
                out.append(transliterateWord(input.substring(start, i)))
            } else {
                out.append(ch)
                i++
            }
        }
        return out.toString()
    }

    private fun projectAuthority(value: String): String {
        val trimmed = value.trim()
        if (trimmed == "МВР") return "Ministry of Interior"
        if (trimmed.startsWith("МВР ")) {
            val city = transliterate(trimmed.removePrefix("МВР ").trim())
            return "Ministry of Interior — $city"
        }
        return transliterate(value)
    }

    private fun projectAddress(value: String): String {
        val trimmed = value.trim()
        if (trimmed.startsWith("гр. ")) {
            val rest = trimmed.removePrefix("гр. ")
            val comma = rest.indexOf(',')
            if (comma > 0) {
                val city = transliterate(rest.substring(0, comma).trim())
                val street = transliterate(rest.substring(comma + 1).trim())
                if (city.isNotEmpty() && street.isNotEmpty()) {
                    return "$street, $city"
                }
            }
        }
        return transliterate(value)
    }

    private fun transliterateWord(word: String): String {
        WORD_EXCEPTIONS[word]?.let { return it }
        val allUpper = word.length > 1 && word.all { it.isUpperCase() }
        val lower = word.lowercase()
        // Statutory rule (Art. 5): word-final "-ия" transliterates as "-ia".
        val finalIa = lower.endsWith("ия")
        val limit = if (finalIa) word.length - 2 else word.length
        val out = StringBuilder(word.length + 4)
        for (index in 0 until limit) {
            val ch = word[index]
            val mapped = LOWERCASE_MAP[ch.lowercaseChar()] ?: ch.toString()
            out.append(applyCase(mapped, ch.isUpperCase(), allUpper))
        }
        if (finalIa) {
            val iUpper = word[word.length - 2].isUpperCase()
            val aUpper = word[word.length - 1].isUpperCase()
            out.append(if (allUpper || iUpper) 'I' else 'i')
            out.append(if (allUpper || aUpper) 'A' else 'a')
        }
        return out.toString()
    }

    private fun applyCase(mapped: String, isUpper: Boolean, allUpper: Boolean): String = when {
        !isUpper -> mapped
        allUpper -> mapped.uppercase()
        else -> mapped.replaceFirstChar { it.uppercaseChar() }
    }

    private fun isCyrillicLetter(ch: Char): Boolean = ch.lowercaseChar() in LOWERCASE_MAP
}
