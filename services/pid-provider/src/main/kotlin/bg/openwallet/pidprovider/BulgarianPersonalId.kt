package bg.openwallet.pidprovider

import java.time.DateTimeException
import java.time.LocalDate

enum class PersonalIdKind {
    EGN,
    LNCH,
    SYNTHETIC_TEST,
}

data class ParsedPersonalId(
    val kind: PersonalIdKind,
    val value: String,
    val birthDate: LocalDate? = null,
)

/**
 * Validates Bulgarian national personal identifiers (EGN / ЕГН and LNCh / ЛНЧ)
 * per the Bulgarian Civil Registration Act, with explicit opt-in separation for
 * synthetic test identifiers so production admission never accepts test markers.
 */
object BulgarianPersonalId {
    private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
    private val LNCH_WEIGHTS = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)
    private val TEN_DIGITS = Regex("^[0-9]{10}$")
    private val SYNTHETIC_PREFIX = Regex("^SYN-[A-Za-z0-9-]{4,32}$")
    private val SYNTHETIC_IMPOSSIBLE_EGN = Regex("^[0-9]{2}9999[0-9]{4}$")

    fun parse(value: String, allowSynthetic: Boolean = false): ParsedPersonalId? {
        parseEgn(value)?.let { return it }
        parseLnch(value)?.let { return it }
        if (allowSynthetic && isSyntheticTestId(value)) {
            return ParsedPersonalId(PersonalIdKind.SYNTHETIC_TEST, value)
        }
        return null
    }

    fun isValidProductionId(value: String): Boolean = parse(value, allowSynthetic = false) != null

    fun parseEgn(value: String): ParsedPersonalId? {
        if (!TEN_DIGITS.matches(value)) return null
        val yy = value.substring(0, 2).toInt()
        val rawMonth = value.substring(2, 4).toInt()
        val day = value.substring(4, 6).toInt()
        val (year, month) = when (rawMonth) {
            in 1..12 -> (1900 + yy) to rawMonth
            in 21..32 -> (1800 + yy) to (rawMonth - 20)
            in 41..52 -> (2000 + yy) to (rawMonth - 40)
            else -> return null
        }
        val birthDate = try {
            LocalDate.of(year, month, day)
        } catch (_: DateTimeException) {
            return null
        }
        var sum = 0
        for (i in 0 until 9) {
            sum += (value[i] - '0') * EGN_WEIGHTS[i]
        }
        val expectedCheck = (sum % 11).let { if (it == 10) 0 else it }
        if (value[9] - '0' != expectedCheck) return null
        return ParsedPersonalId(PersonalIdKind.EGN, value, birthDate)
    }

    fun parseLnch(value: String): ParsedPersonalId? {
        if (!TEN_DIGITS.matches(value)) return null
        if (value == "0000000000") return null
        var sum = 0
        for (i in 0 until 9) {
            sum += (value[i] - '0') * LNCH_WEIGHTS[i]
        }
        val expectedCheck = sum % 10
        if (value[9] - '0' != expectedCheck) return null
        return ParsedPersonalId(PersonalIdKind.LNCH, value)
    }

    fun isSyntheticTestId(value: String): Boolean =
        SYNTHETIC_PREFIX.matches(value) ||
            (SYNTHETIC_IMPOSSIBLE_EGN.matches(value) && parseEgn(value) == null && parseLnch(value) == null)
}
