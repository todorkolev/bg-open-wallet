package bg.openwallet.androidwallet

import java.text.Normalizer
import java.time.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BulgarianPersonalIdTest {
    private fun validEgn(yy: Int, rawMonth: Int, day: Int, seq: Int): String {
        val weights = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
        val body = "%02d%02d%02d%03d".format(yy, rawMonth, day, seq)
        val sum = body.indices.sumOf { (body[it] - '0') * weights[it] }
        val check = (sum % 11).let { if (it == 10) 0 else it }
        return "$body$check"
    }

    private fun validLnch(firstNine: String): String {
        val weights = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)
        val sum = firstNine.indices.sumOf { (firstNine[it] - '0') * weights[it] }
        val check = sum % 10
        return "$firstNine$check"
    }

    @Test
    fun parsesValidEgnsAcross19th20thAnd21stCenturiesAndLeapYears() {
        val egn19th = validEgn(95, 25, 10, 123) // 1895-05-10
        val parsed19th = BulgarianPersonalId.parse(egn19th)
        assertNotNull(parsed19th)
        assertEquals(PersonalIdKind.EGN, parsed19th?.kind)
        assertEquals(LocalDate.of(1895, 5, 10), parsed19th?.birthDate)
        assertTrue(BulgarianPersonalId.isValidProductionId(egn19th))

        val egn20th = validEgn(90, 5, 14, 456) // 1990-05-14
        val parsed20th = BulgarianPersonalId.parse(egn20th)
        assertEquals(PersonalIdKind.EGN, parsed20th?.kind)
        assertEquals(LocalDate.of(1990, 5, 14), parsed20th?.birthDate)

        val egn21stLeap = validEgn(0, 42, 29, 789) // 2000-02-29 (leap year)
        val parsed21st = BulgarianPersonalId.parse(egn21stLeap)
        assertEquals(PersonalIdKind.EGN, parsed21st?.kind)
        assertEquals(LocalDate.of(2000, 2, 29), parsed21st?.birthDate)

        val egn2024Leap = validEgn(24, 42, 29, 101) // 2024-02-29 (leap year)
        assertEquals(LocalDate.of(2024, 2, 29), BulgarianPersonalId.parseEgn(egn2024Leap)?.birthDate)

        // Verify check digit when sum % 11 == 10 (maps to 0)
        val remainderTen = (0..999).firstNotNullOf { seq ->
            val body = "%02d%02d%02d%03d".format(85, 7, 19, seq)
            val weights = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
            val sum = body.indices.sumOf { (body[it] - '0') * weights[it] }
            if (sum % 11 == 10) "${body}0" else null
        }
        assertEquals(PersonalIdKind.EGN, BulgarianPersonalId.parseEgn(remainderTen)?.kind)
    }

    @Test
    fun rejectsInvalidEgnDatesAndChecksums() {
        // Non-leap years Feb 29 (1900 and 2023)
        assertNull(BulgarianPersonalId.parseEgn(validEgn(0, 2, 29, 100)))
        assertNull(BulgarianPersonalId.parseEgn(validEgn(23, 42, 29, 100)))
        // Invalid month 13, 00, 33, 53, 99
        assertNull(BulgarianPersonalId.parseEgn(validEgn(90, 13, 10, 100)))
        assertNull(BulgarianPersonalId.parseEgn(validEgn(90, 0, 10, 100)))
        assertNull(BulgarianPersonalId.parseEgn(validEgn(90, 99, 99, 1)))
        // Wrong check digit
        val good = validEgn(90, 5, 14, 456)
        val badCheck = good.substring(0, 9) + (((good[9] - '0') + 1) % 10)
        assertNull(BulgarianPersonalId.parseEgn(badCheck))
        // Wrong lengths and non-digits
        assertNull(BulgarianPersonalId.parseEgn("123456789"))
        assertNull(BulgarianPersonalId.parseEgn("12345678901"))
        assertNull(BulgarianPersonalId.parseEgn("900514456A"))
    }

    @Test
    fun parsesValidLnchAndRejectsInvalidLnchChecksum() {
        // Choose a prefix that is NOT a valid EGN date (month 88) so parse() resolves cleanly to LNCH.
        val lnch = validLnch("108899123")
        val parsed = BulgarianPersonalId.parse(lnch)
        assertNotNull(parsed)
        assertEquals(PersonalIdKind.LNCH, parsed?.kind)
        assertNull(parsed?.birthDate)
        assertTrue(BulgarianPersonalId.isValidProductionId(lnch))

        val badLnch = lnch.substring(0, 9) + (((lnch[9] - '0') + 1) % 10)
        assertNull(BulgarianPersonalId.parseLnch("0000000000"))
        assertFalse(BulgarianPersonalId.isValidProductionId("0000000000"))
        assertNull(BulgarianPersonalId.parseLnch(badLnch))
        assertFalse(BulgarianPersonalId.isValidProductionId(badLnch))
    }

    @Test
    fun rejectsSyntheticIdsInProductionAndAcceptsOnlyWhenExplicitlyAllowed() {
        val impossibleEgn = "9099990001"
        val syntheticPrefixed = "SYN-BG-0001"

        // Must never pass as real EGN or real LNCh.
        assertNull(BulgarianPersonalId.parseEgn(impossibleEgn))
        assertNull(BulgarianPersonalId.parseLnch(impossibleEgn))
        assertNull(BulgarianPersonalId.parseEgn(syntheticPrefixed))
        assertNull(BulgarianPersonalId.parseLnch(syntheticPrefixed))

        // Production admission (allowSynthetic = false) MUST reject both.
        assertNull(BulgarianPersonalId.parse(impossibleEgn, allowSynthetic = false))
        assertNull(BulgarianPersonalId.parse(syntheticPrefixed, allowSynthetic = false))
        assertFalse(BulgarianPersonalId.isValidProductionId(impossibleEgn))
        assertFalse(BulgarianPersonalId.isValidProductionId(syntheticPrefixed))

        // Explicit synthetic opt-in accepts both with SYNTHETIC_TEST kind.
        assertTrue(BulgarianPersonalId.isSyntheticTestId(impossibleEgn))
        assertTrue(BulgarianPersonalId.isSyntheticTestId(syntheticPrefixed))
        assertEquals(
            ParsedPersonalId(PersonalIdKind.SYNTHETIC_TEST, impossibleEgn),
            BulgarianPersonalId.parse(impossibleEgn, allowSynthetic = true),
        )
        assertEquals(
            ParsedPersonalId(PersonalIdKind.SYNTHETIC_TEST, syntheticPrefixed),
            BulgarianPersonalId.parse(syntheticPrefixed, allowSynthetic = true),
        )
    }

    @Test
    fun transliteratesBulgarianCyrillicClaimsPerTransliterationAct() {
        assertEquals("Petrov", BulgarianTransliteration.projectForEnglish("family_name", "Петров"))
        assertEquals("Ivan Georgiev", BulgarianTransliteration.projectForEnglish("given_name", "Иван Георгиев"))
        assertEquals("Sofia, Bulgaria", BulgarianTransliteration.projectForEnglish("birth_place", "София, България"))
        assertEquals(
            "bul. Vitosha 1, Sofia",
            BulgarianTransliteration.projectForEnglish("resident_address", "гр. София, бул. Витоша 1"),
        )
        assertEquals(
            "Ministry of Interior — Sofia",
            BulgarianTransliteration.projectForEnglish("issuing_authority", "МВР София"),
        )
        assertEquals("9099990001", BulgarianTransliteration.projectForEnglish("personal_administrative_number", "9099990001"))
    }

    @Test
    fun textDisclosureValueSupportsNfcUtf8CyrillicAndRejectsControlOrNonNfc() {
        assertEquals("Петров", TextDisclosureValue("Петров").value)
        assertEquals("Иван Георгиев", TextDisclosureValue("Иван Георгиев").value)
        assertEquals("гр. София, бул. Витоша 1", TextDisclosureValue("гр. София, бул. Витоша 1").value)

        // Blank, control chars, and non-NFC decomposed sequences must still be rejected.
        assertThrows(IllegalArgumentException::class.java) { TextDisclosureValue("") }
        assertThrows(IllegalArgumentException::class.java) { TextDisclosureValue("   ") }
        assertThrows(IllegalArgumentException::class.java) { TextDisclosureValue("Петров\n") }
        assertThrows(IllegalArgumentException::class.java) { TextDisclosureValue("Петров\u0000") }
        val nfd = Normalizer.normalize("Йоан", Normalizer.Form.NFD)
        assertTrue(nfd != "Йоан")
        assertThrows(IllegalArgumentException::class.java) { TextDisclosureValue(nfd) }
    }
}
