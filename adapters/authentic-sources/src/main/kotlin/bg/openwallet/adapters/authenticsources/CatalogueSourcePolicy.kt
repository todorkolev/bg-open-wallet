package bg.openwallet.adapters.authenticsources

import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueEnvelope
import bg.openwallet.services.catalogue.CatalogueReason
import bg.openwallet.services.catalogue.CatalogueRefusal

/** FULL only. This projection may narrow locally configured source policy. */
class CatalogueSourcePolicy(cache: CatalogueCache, configuredProfiles: Set<String>) {
    private val catalogue = cache
    private val localProfiles = java.util.Set.copyOf(configuredProfiles)

    fun refresh(envelope: CatalogueEnvelope?) {
        catalogue.refresh(envelope)
    }

    fun requireSourceProfile(profile: String): String {
        val snapshot = catalogue.current()
        if (profile !in localProfiles || profile !in snapshot.sourceProfiles) {
            throw CatalogueRefusal(CatalogueReason.UNKNOWN)
        }
        return snapshot.reference
    }
}
