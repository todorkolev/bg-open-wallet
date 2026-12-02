package bg.openwallet.trustpublication

import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import javax.security.auth.x500.X500Principal

/** ETSI TS 119 612 service information extension namespace (Qualifications, eSigDir legacy). */
const val ETSI_TSL_SIE_NS: String = "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#"

/** One language-tagged value; unlike a `Map<lang, value>` it preserves repeated languages (e.g. several English trade names). */
data class XmlLangName(val lang: String, val value: String)

/**
 * The non-certificate identities of a `ServiceDigitalIdentity` (ETSI TS 119 612 §5.5.3):
 * `X509SubjectName` values and base64 `X509SKI` values. Service history instances typically carry only these.
 */
data class XmlDigitalIdentity(
    val subjectNames: List<String> = emptyList(),
    val skisBase64: List<String> = emptyList(),
) {
    fun isEmpty(): Boolean = subjectNames.isEmpty() && skisBase64.isEmpty()

    /**
     * True when [cert]'s SubjectKeyIdentifier equals a listed SKI and, if subject names are listed, its subject
     * also equals one of them (a subject name alone never identifies a key).
     */
    fun identifies(cert: X509Certificate): Boolean {
        if (skisBase64.isEmpty()) return false
        val certSki = subjectKeyIdentifier(cert) ?: return false
        val skiMatch = skisBase64.any { listed ->
            runCatching { Base64.getMimeDecoder().decode(listed) }.getOrNull()?.contentEquals(certSki) == true
        }
        if (!skiMatch) return false
        if (subjectNames.isEmpty()) return true
        return subjectNames.any { name ->
            runCatching { X500Principal(name) == cert.subjectX500Principal }.getOrDefault(false)
        }
    }

    companion object {
        /** Extracts the keyIdentifier from the SubjectKeyIdentifier extension (OCTET STRING in OCTET STRING). */
        fun subjectKeyIdentifier(cert: X509Certificate): ByteArray? {
            val outer = cert.getExtensionValue("2.5.29.14") ?: return null
            val inner = derOctetStringContent(outer) ?: return null
            return derOctetStringContent(inner)
        }

        private fun derOctetStringContent(der: ByteArray): ByteArray? {
            if (der.size < 2 || der[0] != 0x04.toByte()) return null
            val first = der[1].toInt() and 0xFF
            val (length, offset) = when {
                first < 0x80 -> first to 2
                first == 0x81 && der.size >= 3 -> (der[2].toInt() and 0xFF) to 3
                first == 0x82 && der.size >= 4 -> (((der[2].toInt() and 0xFF) shl 8) or (der[3].toInt() and 0xFF)) to 4
                else -> return null
            }
            if (offset + length != der.size) return null
            return der.copyOfRange(offset, offset + length)
        }
    }
}

/** `Qualifications/QualificationElement` (ETSI TS 119 612 §5.5.9.2). */
data class XmlQualificationElement(
    val qualifierUris: List<String>,
    val criteriaAssert: String?,
    val policyIdentifiers: List<String> = emptyList(),
    /** `KeyUsageBit name="…"` → value. */
    val keyUsageBits: Map<String, Boolean> = emptyMap(),
)

/** `TakenOverBy` extension (ETSI TS 119 612 §5.5.9.3). */
data class XmlTakenOverBy(
    val uri: String,
    val tspNames: Map<String, String>,
    val schemeOperatorNames: Map<String, String>,
    val schemeTerritory: String,
)

/** Parsed `ServiceInformationExtensions`. */
data class XmlServiceExtensions(
    /** `AdditionalServiceInformation/URI` values (e.g. `…/SvcInfoExt/ForeSignatures`). */
    val additionalServiceInformation: List<String> = emptyList(),
    val qualifications: List<XmlQualificationElement> = emptyList(),
    val takenOverBy: List<XmlTakenOverBy> = emptyList(),
    /** Number of `Extension Critical="true"` entries that were not understood; such a service must not be relied on. */
    val unrecognizedCriticalExtensions: Int = 0,
) {
    fun isEmpty(): Boolean =
        additionalServiceInformation.isEmpty() && qualifications.isEmpty() && takenOverBy.isEmpty() && unrecognizedCriticalExtensions == 0
}

/** One `ServiceHistory/ServiceHistoryInstance` (ETSI TS 119 612 §5.6). */
data class XmlServiceHistoryInstance(
    val serviceTypeIdentifier: String,
    val serviceNames: Map<String, String>,
    val serviceStatus: String,
    val statusStartingTime: Instant,
    val digitalIdentity: XmlDigitalIdentity = XmlDigitalIdentity(),
    val certificatesBase64: List<String> = emptyList(),
    val extensions: XmlServiceExtensions = XmlServiceExtensions(),
)
