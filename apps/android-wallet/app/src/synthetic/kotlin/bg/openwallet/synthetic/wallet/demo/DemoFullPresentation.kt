package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.HistoryEnvelope
import bg.openwallet.androidwallet.HistoryParty
import bg.openwallet.androidwallet.HolderReaderAuthVerifier
import bg.openwallet.androidwallet.HolderReaderBinding
import bg.openwallet.androidwallet.HolderReaderKeyPurpose
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.PoaRemoteConsumptionJournal
import bg.openwallet.androidwallet.PresentationPayload
import bg.openwallet.androidwallet.ProofOfAgeGenerationStore
import bg.openwallet.androidwallet.ProximitySessionBinding
import bg.openwallet.androidwallet.RemoteAgeProofConsumer
import bg.openwallet.androidwallet.TransactionResult
import bg.openwallet.androidwallet.TransactionType
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.demo.DemoCbor
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.publicKey
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.unb64
import bg.openwallet.synthetic.wallet.zkp.AgePredicateInput
import bg.openwallet.synthetic.wallet.zkp.AgePredicateProver
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver
import bg.openwallet.synthetic.wallet.zkp.PredicateProofDetails

internal fun fullPresentation(
    now: Long,
    party: HistoryParty,
    purpose: String,
    credentialType: String,
    claim: String,
    refusal: FullIssue? = null,
    denied: Boolean = false,
): LocalHistoryRecord {
    val complete = refusal == null && !denied
    return LocalHistoryRecord(
        HistoryEnvelope(reference(), utc(now), TransactionType.Presentation,
            if (complete) TransactionResult.Completed else TransactionResult.NotCompleted),
        PresentationPayload(
            party, false, null, "${party.contact}/registration", listOf(purpose),
            listOf("${party.contact}/privacy"), REPORT_SUPERVISOR, listOf(credentialType), listOf(claim),
            if (complete) listOf(claim) else emptyList(), refusal?.name ?: if (denied) "user_denied" else null,
        ),
    )
}

internal val PEER_PARTY = HistoryParty(
    "synthetic-wallet-demo", "wallet", "Synthetic peer wallet", "https://wallet.bg-open-wallet.test", "BG",
)
internal val PREDICATE_PARTY = HistoryParty(
    "synthetic-age-check", "relying-party", "Synthetic age verifier", "https://age-check.rp.bg-open-wallet.test", "BG",
)

/** Local fixture for signed unit status and TS9-shaped reader authentication. */
internal class DemoPeerExchange(private val now: () -> Long) {
    private val statusAuthority = p256()
    private val reader = p256()
    private val holder = p256()
    private val chain = SyntheticCorePrimitives.certificate(reader.public, reader = true)
    private val pendingVerifier = mutableMapOf<String, Long>()

    fun authorizeHolder(engagement: WalletOwnedMdocEngagement, trust: PeerTrust, consent: Boolean): Boolean {
        val sessionKey = p256()
        return engagement.establish(sessionKey.public).use { session ->
            val transcript = session.sessionTranscript
            val request = json(listOf("ReaderAuthentication", b64(transcript), DisclosureMinimizer.AGE_ATTRIBUTE))
            val auth = CoseSign1.signDetached(reader.private, request)
            try {
                verifyStatus(status(trust, digest(request)), digest(request))
                ProximitySessionBinding(engagement.walletSessionPublicKey, sessionKey.public, chain.leaf(), holder.public)
                HolderReaderAuthVerifier.verify(
                    HolderReaderBinding("synthetic-wallet-demo", "local-ts9", digest(chain.leafDer), HolderReaderKeyPurpose.READER_AUTH_ONLY),
                    request, auth, chain.leaf(), chain.root(),
                )
                if (consent) {
                    val claim = json(mapOf(DisclosureMinimizer.AGE_ATTRIBUTE to "true"))
                    try {
                        val result = session.encryptDeviceResponse(claim)
                        result.encoded.fill(0)
                        result.ciphertextAndTag.fill(0)
                    } finally {
                        claim.fill(0)
                    }
                }
                consent
            } finally {
                transcript.fill(0)
                request.fill(0)
                auth.fill(0)
            }
        }
    }

    fun makeFixture(trust: PeerTrust): ByteArray {
        val engagement = WalletOwnedMdocEngagement.start().qrUri
        val expires = now() + 60
        pendingVerifier.entries.removeAll { it.value <= now() }
        pendingVerifier[digest(engagement.toByteArray())] = expires
        val claims = mapOf(
            "engagement" to engagement, "claim" to DisclosureMinimizer.AGE_ATTRIBUTE, "value" to "true", "exp" to expires,
        )
        val response = signed("synthetic-ts9-peer-response", claims, holder)
        return json(mapOf("engagement" to engagement, "status" to status(trust, digest(engagement.toByteArray())), "response" to response))
    }

    fun clear() = pendingVerifier.clear()

    fun verify(envelope: ByteArray): Boolean {
        try {
            val fields = validated(FullIssue.INVALID_ENGAGEMENT) {
                require(envelope.size in 1..4096)
                objectOf(envelope).also { require(it.keys == setOf("engagement", "status", "response")) }
            }
            val uri = fields["engagement"] as? String ?: throw FullRefusal(FullIssue.INVALID_ENGAGEMENT)
            validateEngagement(uri)
            val hash = digest(uri.toByteArray())
            val expires = pendingVerifier.remove(hash) ?: throw FullRefusal(FullIssue.PEER_REPLAY)
            requireFull(now() < expires, FullIssue.REQUEST_EXPIRED)
            verifyStatus(fields["status"] as? String ?: "", hash)
            return validated(FullIssue.PEER_UNTRUSTED) {
                val result = verifyJws(fields.getValue("response") as String, holder.public, "synthetic-ts9-peer-response")
                require(result == mapOf(
                    "engagement" to uri, "claim" to DisclosureMinimizer.AGE_ATTRIBUTE, "value" to "true", "exp" to expires,
                ))
                true
            }
        } finally {
            envelope.fill(0)
        }
    }

    private fun validateEngagement(uri: String) = validated(FullIssue.INVALID_ENGAGEMENT) {
        require(uri.startsWith("mdoc:") && uri.length <= 300)
        val raw = unb64(uri.removePrefix("mdoc:"))
        try {
            val fields = DemoCbor.decode(raw) as Map<*, *>
            require(fields.keys == setOf(0L, 1L, 2L))
            require(fields[0L] == WalletOwnedMdocEngagement.DEVICE_ENGAGEMENT_VERSION)
            val security = fields[1L] as List<*>
            require(security.size == 2 && security[0] == 1L)
            val cose = security[1] as DemoCbor.Tag
            require(cose.number == 24)
            val key = DemoCbor.decode(cose.value as ByteArray) as Map<*, *>
            require(key.keys == setOf(1L, -1L, -2L, -3L) && key[1L] == 2L && key[-1L] == 1L)
            require((key[-2L] as ByteArray).size == 32 && (key[-3L] as ByteArray).size == 32)
            val ble = (fields[2L] as List<*>).single() as List<*>
            require(ble.size == 3 && ble[0] == 2L && ble[1] == 1L)
            val options = ble[2] as Map<*, *>
            require(options.keys == setOf(0L, 1L, 10L) && options[0L] == true && options[1L] == false)
            require((options[10L] as? ByteArray)?.size == 16)
        } finally {
            raw.fill(0)
        }
    }

    private fun status(trust: PeerTrust, binding: String): String = signed(
        "synthetic-ts9-unit-status",
        mapOf("unit" to thumbprint(reader.public), "binding" to binding, "status" to trust.name, "exp" to now() + 60),
        if (trust == PeerTrust.UNTRUSTED) p256() else statusAuthority,
    )

    private fun verifyStatus(token: String, binding: String) {
        val claims = validated(FullIssue.PEER_UNTRUSTED) {
            verifyJws(token, statusAuthority.public, "synthetic-ts9-unit-status").also {
                require(it["unit"] == thumbprint(reader.public) && it["binding"] == binding && (it["exp"] as Long) > now())
            }
        }
        requireFull(claims["status"] != PeerTrust.REVOKED.name, FullIssue.PEER_REVOKED)
        requireFull(claims["status"] == PeerTrust.CURRENT.name, FullIssue.PEER_UNTRUSTED)
    }
}

/** The native proof is prepared and verified before committing the slot and delivering the response. */
internal fun demonstrateAgePredicate(
    age: StoredCredential.Age,
    ordinal: Int,
    request: PredicateRequest,
    catalogue: DemoCatalogue,
    journal: PoaRemoteConsumptionJournal,
    prover: AgePredicateProver,
    now: () -> Long,
    receive: (ByteArray) -> Unit = {},
): PredicateProofDetails {
    val verified = age.verifiedCredentials()
    val generation = age.generation(verified)
    val pool = ProofOfAgeGenerationStore(generation, journal)
    val holder = age.holderPublicKeys.getOrNull(ordinal)?.let(::publicKey)
        ?: throw FullRefusal(FullIssue.AGE_REQUIRED)
    requireFull(thumbprint(holder) == verified[ordinal]["jkt"], FullIssue.AGE_REQUIRED)
    val mdoc = age.ageMdocs.getOrNull(ordinal) ?: throw FullRefusal(FullIssue.PREDICATE_REISSUE_REQUIRED)
    requireFull(digest(mdoc) == verified[ordinal]["mdoc_sha256"], FullIssue.AGE_REQUIRED)
    val transcript = DemoCbor.encode(listOf(null, null, listOf(
        "BGOW_SYNTHETIC_AGE_PREDICATE_V1", AGE_PROFILE, AGE_PREDICATE, LongfellowAndroidProver.CIRCUIT_SHA256,
        PREDICATE_PARTY.contact, request.id, request.expires,
    )))
    var result: PredicateProofDetails? = null
    try {
        RemoteAgeProofConsumer(pool, catalogue.admission, catalogue.build).present(
            generation.generationId, ordinal,
            prepareLocalProof = { _, selected ->
                val timestamp = now()
                val proofInput = AgePredicateInput(mdoc, age.issuerSpki, transcript, timestamp) { authentication ->
                    CoseSign1.signDetached(privateKey(age.privateKeys[selected]), authentication)
                }
                val proof = prover.prove(proofInput)
                val finishedAt = now()
                if (finishedAt >= request.expires || finishedAt >= verified[ordinal].getValue("exp") as Long) {
                    proof.bytes.fill(0)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                result = proof.details
                proof.bytes
            },
            sendResponse = receive,
        )
        return checkNotNull(result)
    } finally {
        transcript.fill(0)
    }
}
