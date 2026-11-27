package bg.openwallet.adapters.identitymatching

import java.net.URI
import java.time.Clock
import java.time.LocalDate

enum class CountryPairFixture { TRANSLITERATION, MULTIPLE_NAMES, DATE_VARIATION, PLACE_VARIATION, HOMONYMS, MISSING_FIELDS }

/** The synthetic source generates rows for the selected transaction without retaining a person index. */
class GeneratedCountryPairSource(
    private val clock: Clock,
    private val fixtureForTransaction: (MatchingBinding) -> CountryPairFixture,
) : MatchingFixtureSource {
    override fun read(endpoint: URI, binding: MatchingBinding): MatchingSourceEvidence {
        if (endpoint != MATCHING_SOURCE_ENDPOINT) throw MatchingRefusal(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED)
        val date = LocalDate.of(1990, 2, 3)
        val exact = MatchingAttributes("Елица  Мария", "Стоянова", date, "София")
        val candidates = when (fixtureForTransaction(binding)) {
            CountryPairFixture.TRANSLITERATION -> listOf(exact)
            CountryPairFixture.MULTIPLE_NAMES -> listOf(MatchingAttributes("ЕЛИЦА МАРИЯ", "Стоянова", date, "София"))
            CountryPairFixture.DATE_VARIATION -> listOf(MatchingAttributes(exact.givenNames, exact.familyName, date.plusDays(1), exact.birthPlace))
            CountryPairFixture.PLACE_VARIATION -> listOf(MatchingAttributes(exact.givenNames, exact.familyName, date, "Пловдив"))
            CountryPairFixture.HOMONYMS -> listOf(exact, MatchingAttributes("Élitsa Mariya", "Stoyanova", date, "Sofiya"))
            CountryPairFixture.MISSING_FIELDS -> listOf(MatchingAttributes(exact.givenNames, exact.familyName, date, null))
        }
        return MatchingSourceEvidence(binding, MatchingProvenance(MATCHING_COUNTRY_PAIR, endpoint, clock.instant()), candidates)
    }
}
