package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1Reader
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocReaderRequestBuilder
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/**
 * Builds the verifier's ISO/IEC 18013-5 `DeviceRequest` for exactly one `eu.europa.ec.av.1`
 * DocRequest asking only for `age_over_18` with `intentToRetain = false`, and attaches
 * `readerAuth`: a detached ES256 `COSE_Sign1` over
 * `ReaderAuthenticationBytes = #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])`
 * signed by the provisioned, non-exportable reader key, carrying the registered reader leaf in
 * `x5chain`. There is no unsigned fallback: a missing or mismatched key/certificate throws.
 */
class ReaderRequestSigner private constructor(
    val readerLeaf: X509Certificate,
    val trustedRoot: X509Certificate,
    val syntheticCrlDer: ByteArray? = null,
    private val signItems: (sessionTranscript: ByteArray, itemsRequestBytes: ByteArray) -> ByteArray,
) {
    constructor(keys: ReaderAuthKeyStore, registration: ReaderAuthRegistration, syntheticCrlDer: ByteArray? = null) : this(
        registration.leaf,
        registration.acceptedRoot,
        syntheticCrlDer,
        { transcript, items -> registrationSigned(keys, registration, transcript, items) },
    )

    /**
     * ReaderAuth-signed DeviceRequest for exactly `age_over_18` from [profile]'s docType, in the
     * namespace equal to that docType, with `intentToRetain = false`.
     */
    fun signedAgeDeviceRequest(
        sessionTranscript: ByteArray,
        profile: AgeCheckProfile = AgeCheckProfile.AGE_VERIFICATION,
    ): ByteArray {
        require(profile == AgeCheckProfile.AGE_VERIFICATION) { "Unsupported age-check docType" }
        require(sessionTranscript.isNotEmpty()) { "SessionTranscript is required for ReaderAuth" }
        val items = MdocReaderRequestBuilder.itemsRequestBytes(
            profile.docType,
            mapOf(profile.docType to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
            intentToRetain = false,
        )
        return signItems(sessionTranscript, items)
    }

    companion object {
        /** Synthetic demo registration for an existing local reader key alias; fails closed when absent. */
        fun synthetic(keys: ReaderAuthKeyStore, alias: String): ReaderRequestSigner {
            val key = keys.open(alias) ?: throw ReaderRefused(RefusalCode.READER_KEY_UNAVAILABLE)
            val issued = SyntheticReaderRegistration.issue(alias, key.publicKey)
            return ReaderRequestSigner(keys, issued.current, issued.crlDer)
        }

        /**
         * Signer for a reader provisioned through [VerifierReaderProvisioning]: the non-exportable key
         * at [alias] signs, and the issued chain ([chain] leaf first, ending at the issuing root) is
         * carried in `x5chain`. A missing key or a leaf that does not certify that key fails closed.
         */
        fun provisioned(
            keys: ReaderAuthKeyStore,
            alias: String,
            chain: List<X509Certificate>,
            clock: () -> Instant? = { null },
            readerAccessPolicy: () -> ProximityReaderAccessPolicy? = { null },
            plannedTeardown: () -> Instant? = { null },
            expectedIntendedUse: String = VerifierReaderProvisioning.DEFAULT_INTENDED_USE,
            requiredAttributes: Set<String> = setOf(DisclosureMinimizer.AGE_ATTRIBUTE),
        ): ReaderRequestSigner {
            require(chain.size >= 2) { "Provisioned reader chain must end at its issuing root" }
            val key = keys.open(alias) ?: throw ReaderRefused(RefusalCode.READER_KEY_UNAVAILABLE)
            val leaf = chain.first()
            val leafIssuer = chain[1]
            if (!key.publicKey.encoded.contentEquals(leaf.publicKey.encoded)) throw ReaderRefused(RefusalCode.READER_KEY_MISMATCH)
            fun enforceProvisionedAccess(now: Instant) {
                val leafNotBefore = leaf.notBefore.toInstant()
                val leafNotAfter = leaf.notAfter.toInstant()
                if (!leafNotBefore.isBefore(leafNotAfter) ||
                    Duration.between(leafNotBefore, leafNotAfter) > VerifierReaderProvisioning.MAX_LEAF_VALIDITY ||
                    leafNotAfter.isAfter(leafIssuer.notAfter.toInstant())
                ) {
                    throw ReaderRefused(RefusalCode.READER_AUTH_INVALID)
                }
                runCatching { plannedTeardown() }.getOrNull()?.let { teardown ->
                    if (leafNotAfter.isAfter(teardown)) throw ReaderRefused(RefusalCode.READER_AUTH_INVALID)
                }
                try {
                    leaf.checkValidity(java.util.Date.from(now))
                } catch (_: java.security.cert.CertificateExpiredException) {
                    throw ReaderRefused(RefusalCode.READER_CERTIFICATE_EXPIRED)
                } catch (_: java.security.cert.CertificateNotYetValidException) {
                    throw ReaderRefused(RefusalCode.READER_CERTIFICATE_NOT_YET_VALID)
                }
                val rawPolicy = runCatching { readerAccessPolicy() }.getOrNull()
                    ?: throw ReaderRefused(RefusalCode.TRUST_UNCONFIGURED)
                val boundPolicy = if (rawPolicy.expectedIntendedUse == null) {
                    rawPolicy.copy(expectedIntendedUse = expectedIntendedUse)
                } else {
                    if (rawPolicy.expectedIntendedUse != expectedIntendedUse) {
                        throw ReaderRefused(RefusalCode.READER_AUTH_INVALID)
                    }
                    rawPolicy
                }
                try {
                    MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                        policy = boundPolicy,
                        leaf = leaf,
                        leafIssuer = leafIssuer,
                        requestedAttributes = requiredAttributes,
                        now = now,
                    )
                } catch (_: RuntimeException) {
                    throw ReaderRefused(RefusalCode.READER_AUTH_INVALID)
                }
            }
            val initialNow = runCatching { clock() }.getOrNull()
                ?: throw ReaderRefused(RefusalCode.TRUST_UNCONFIGURED)
            enforceProvisionedAccess(initialNow)
            val x5chain = chain.dropLast(1).map { it.encoded }
            return ReaderRequestSigner(leaf, chain.last()) { transcript, items ->
                val current = keys.open(alias) ?: throw ReaderRefused(RefusalCode.READER_KEY_UNAVAILABLE)
                if (!current.publicKey.encoded.contentEquals(leaf.publicKey.encoded)) {
                    throw ReaderRefused(RefusalCode.READER_KEY_MISMATCH)
                }
                val now = runCatching { clock() }.getOrNull()
                    ?: throw ReaderRefused(RefusalCode.TRUST_UNCONFIGURED)
                enforceProvisionedAccess(now)
                MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, x5chain, current::signEs256Der)
            }
        }

        private fun registrationSigned(
            keys: ReaderAuthKeyStore,
            registration: ReaderAuthRegistration,
            sessionTranscript: ByteArray,
            items: ByteArray,
        ): ByteArray = ProximitySessionEraser().use { eraser ->
            val readerAuthentication = eraser.own(MdocReaderRequestBuilder.readerAuthenticationBytes(sessionTranscript, items))
            val detached = ReaderAuthenticator(keys).authenticate(
                registration,
                PresentedReaderAuth.Certificate(registration.leaf),
                readerAuthentication,
                eraser,
            )
            val signature = eraser.own(CoseSign1Reader(detached).read().signature)
            val readerAuth = MdocReaderRequestBuilder.readerAuthCoseSign1(signature, listOf(registration.leaf.encoded))
            CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("docRequests") to CborEncoding.array(
                    CborEncoding.map(
                        CborEncoding.text("itemsRequest") to items,
                        CborEncoding.text("readerAuth") to readerAuth,
                    ),
                ),
            )
        }
    }
}
