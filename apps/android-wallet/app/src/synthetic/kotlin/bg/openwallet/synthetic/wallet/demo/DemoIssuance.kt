package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.publicKey
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey

internal const val PID_ISSUER = "Synthetic BG PID Provider"
internal const val AGE_ISSUER = "Synthetic BG Age Attestation Provider"
internal const val MDL_ISSUER = "Ministry of Interior (sample issuer)"
internal const val EHIC_ISSUER = "NHIF · European Health Insurance Card (sample issuer)"
internal const val PID_TYPE = "urn:eudi:pid:1"
internal const val PID_MDOC_TYPE = "eu.europa.ec.eudi.pid.1"
internal const val MDL_DOC_TYPE = "org.iso.18013.5.1.mDL"
internal const val EHIC_TYPE = "urn:eudi:ehic:1"
internal const val PID_AUTHORITY = "https://pid.bg-open-wallet.test"
internal const val MDL_AUTHORITY = "https://mdl.bg-open-wallet.test"
internal const val EHIC_AUTHORITY = "https://ehic.bg-open-wallet.test"
internal val PID_PROVIDER = HistoryParty("synthetic-bg-pid", "provider", PID_ISSUER, PID_AUTHORITY, "BG")
internal val MDL_PROVIDER = HistoryParty("synthetic-bg-mdl", "provider", MDL_ISSUER, MDL_AUTHORITY, "BG")
internal val EHIC_PROVIDER = HistoryParty("synthetic-bg-ehic", "provider", EHIC_ISSUER, EHIC_AUTHORITY, "BG")
internal val PID_CLAIMS = linkedSetOf(
    "family_name",
    "given_name",
    "personal_administrative_number",
    "birth_date",
    "birth_place",
    "nationality",
    "sex",
    "resident_address",
    "document_number",
    "issuance_date",
    "expiry_date",
    "issuing_authority",
    "issuing_country",
)
internal val PID_DISCLOSURE_CLAIMS = linkedSetOf(
    "family_name",
    "given_name",
    "personal_administrative_number",
)
internal val MDL_CLAIMS = linkedSetOf(
    "family_name",
    "given_name",
    "birth_date",
    "birth_place",
    "personal_administrative_number",
    "document_number",
    "driving_privileges",
    "issue_date",
    "expiry_date",
    "issuing_authority",
    "issuing_country",
    "un_distinguishing_sign",
)
internal val MDL_DISCLOSURE_CLAIMS = linkedSetOf(
    "family_name",
    "given_name",
    "document_number",
    "driving_privileges",
    "expiry_date",
)
internal val EHIC_CLAIMS = linkedSetOf(
    "family_name",
    "given_name",
    "birth_date",
    "personal_administrative_number",
    "authentic_source",
    "document_number",
    "starting_date",
    "ending_date",
    "issuing_country",
)
internal val EHIC_DISCLOSURE_CLAIMS = linkedSetOf(
    "personal_administrative_number",
    "document_number",
    "authentic_source",
    "ending_date",
)
internal const val SYNTHETIC_HOLDER_FAMILY_NAME = "Петров"
internal const val SYNTHETIC_HOLDER_GIVEN_NAME = "Иван Георгиев"
internal const val SYNTHETIC_PERSONAL_ID = "9099990001"
internal const val SYNTHETIC_BIRTH_DATE = "1990-05-14"
internal const val SYNTHETIC_BIRTH_PLACE = "София, България"
internal const val SYNTHETIC_RESIDENT_ADDRESS = "гр. София, бул. Витоша 1"
internal const val SYNTHETIC_ISSUING_AUTHORITY = "МВР София"
internal const val SYNTHETIC_PID_DOCUMENT_NUMBER = "648219034"
internal const val SYNTHETIC_MDL_DOCUMENT_NUMBER = "284910375"
internal const val SYNTHETIC_EHIC_DOCUMENT_NUMBER = "80100100009099990001"
internal const val EHIC_AUTHENTIC_SOURCE_CODE = "BG-NHIF-1000"
internal const val SD_JWT_TYPE = "dc+sd-jwt"
private const val PID_SD_TYPE = SD_JWT_TYPE

/** Signed on-device provider fixtures exercise the core binding checks and exact format gate. */
internal class DemoPidTransaction(
    private val scenario: PidScenario,
    private val now: () -> Long,
) {
    private val issuer = p256()
    private val targets = PidContract.exactFormatOrder.associateWith { p256() }
    private val dpop = p256()
    private val attestation = p256()
    private val issuedAt = now()
    private val expiresAt = issuedAt + 300
    private val runId = reference()
    private val txId = reference()
    private val authId = reference()
    private val accessToken = reference(32)
    private val authorizationResult = signed("synthetic-authorization", mapOf(
        "auth" to authId,
        "outcome" to if (scenario == PidScenario.DENIED_AUTHORIZATION) "access_denied" else "authorized",
    ), issuer)
    private val wia = signed("synthetic-wia", mapOf("tx" to txId, "iat" to issuedAt, "exp" to expiresAt), attestation)
    private val tx = PidAuthorizationTokenTransaction(
        authId, txId, runId, digest(authorizationResult.toByteArray()), digest(wia.toByteArray()),
        digest(accessToken.toByteArray()), thumbprint(dpop.public), thumbprint(p256().public),
        1, 1, issuedAt, expiresAt,
    )
    val client: PidIssuanceClient? =
        if (verifyJws(authorizationResult, issuer.public, "synthetic-authorization")["outcome"] == "authorized") {
            PidIssuanceClient(tx)
        } else null

    private var issue = if (client == null) PidIssue.DENIED_AUTHORIZATION else null
    private var mdoc: StoredMdoc? = null
    private var sdJwt: String? = null
    private var mdocExchange: PidCredentialExchange? = null
    private var sdExchange: PidCredentialExchange? = null
    private var nonceRejected = false
    val history = mutableListOf<LocalHistoryRecord>()

    fun progress() = PidProgress(client?.snapshot(), issue)

    fun submit(): PidProgress {
        val machine = requireNotNull(client)
        require(machine.state == PidTransactionState.MDOC_PENDING || machine.state == PidTransactionState.SD_JWT_PENDING)
        val format = if (machine.state == PidTransactionState.MDOC_PENDING) PidFormat.PID_MDOC else PidFormat.PID_SD_JWT_VC
        val target = targets.getValue(format)
        val credentialEnd = "${PID_AUTHORITY}/openid4vci/$runId/credential"
        val nonce = reference(32)
        val jkt = thumbprint(target.public)
        val bound = mapOf("nonce" to nonce, "jkt" to jkt, "tx" to txId)
        val observedAt = if (scenario == PidScenario.EXPIRED_WIA_KA) expiresAt else now()
        val ka = signed("synthetic-ka", bound + ("exp" to expiresAt), attestation)
        val proof = signed("openid4vci-proof+jwt", bound, target)
        val verifiedKa = verifyJws(ka, attestation.public, "synthetic-ka")
        val verifiedProof = verifyJws(proof, target.public, "openid4vci-proof+jwt")
        val verifiedWia = verifyJws(wia, attestation.public, "synthetic-wia")
        fun exchange(credentialDigest: String) = PidCredentialExchange(
                format, PidContract.exactFormatOrder.indexOf(format), PidContract.configurationByFormat.getValue(format),
                credentialEnd, jkt, nonce, verifiedKa.getValue("nonce") as String, verifiedKa.getValue("jkt") as String,
                verifiedProof.getValue("nonce") as String, verifiedProof.getValue("jkt") as String, 1,
                tx.wiaDigest, tx.accessTokenDigest, tx.ordinaryDpopJkt, credentialDigest, 1, false, observedAt,
            )
        val expired = observedAt >= (verifiedWia.getValue("exp") as Long) || observedAt >= (verifiedKa.getValue("exp") as Long)
        if (expired) {
            check(runCatching { machine.submit(exchange(digest(ka.toByteArray())), PidCredentialOutcome.SUCCESS) }
                .exceptionOrNull() is IllegalArgumentException)
            machine.cancelOrCrash()
            issue = PidIssue.EXPIRED_WIA_KA
            return progress()
        }
        val fault = scenario == PidScenario.INVALID_NONCE && !nonceRejected
        val result = signed("synthetic-pid-result", mapOf(
            "tx" to txId, "nonce" to nonce, "outcome" to if (fault) "invalid_nonce" else "success",
        ), issuer)
        val verifiedResult = verifyJws(result, issuer.public, "synthetic-pid-result")
        check(verifiedResult["tx"] == txId && verifiedResult["nonce"] == nonce)
        val credential: ByteArray = when {
            fault -> result.toByteArray()
            format == PidFormat.PID_MDOC -> StoredMdoc.issue(issuer, target.public, syntheticClaims(), issuedAt, issuedAt + 86_400).also { mdoc = it }.encoded
            else -> makeSdJwt(issuer, target.public).also { sdJwt = it }.toByteArray()
        }
        val exchange = exchange(digest(credential))
        if (verifiedResult["outcome"] == "invalid_nonce") {
            machine.submit(exchange, PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS)
            nonceRejected = true
            issue = PidIssue.AUTHENTICATED_INVALID_NONCE
        } else {
            val before = machine.snapshot()
            machine.submit(exchange, PidCredentialOutcome.SUCCESS)
            history += LocalHistoryWriters.credentialIssuance(
                reference(), utc(now()), before, machine.snapshot(), exchange, PID_PROVIDER,
                "$PID_AUTHORITY/registration", true, null,
            )
            if (format == PidFormat.PID_MDOC) mdocExchange = exchange else sdExchange = exchange
            issue = null
        }
        return progress()
    }

    fun prepareActivation(): Pair<StoredCredential.Pid, Long> {
        val at = now()
        val first = requireNotNull(mdocExchange)
        val second = requireNotNull(sdExchange)
        val binding = digest(json(listOf(txId, first.credentialDigest, second.credentialDigest, first.targetKeyJkt, second.targetKeyJkt)))
        val signedReceipt = signed("synthetic-pid-pair-receipt", mapOf(
            "binding" to binding, "activatedAt" to at, "expiresAt" to at + 86_400,
        ), issuer)
        val verifiedReceipt = verifyJws(signedReceipt, issuer.public, "synthetic-pid-pair-receipt")
        val stored = StoredCredential.Pid(
            issuer.public.encoded, requireNotNull(mdoc), requireNotNull(sdJwt),
            targets.getValue(PidFormat.PID_SD_JWT_VC).private.encoded,
            PidPairActivationReceipt(
                txId, runId, first.credentialDigest, second.credentialDigest, first.targetKeyJkt, second.targetKeyJkt,
                verifiedReceipt.getValue("binding") as String, digest(signedReceipt.toByteArray()),
                verifiedReceipt.getValue("activatedAt") as Long, verifiedReceipt.getValue("expiresAt") as Long, 1,
            ),
        )
        stored.project()
        return stored to at
    }

    fun completeActivation(receipt: PidPairActivationReceipt, at: Long) {
        requireNotNull(client).activate(receipt, at)
    }

    fun activate(): StoredCredential.Pid {
        val (stored, at) = prepareActivation()
        completeActivation(stored.receipt, at)
        return stored
    }

    private fun makeSdJwt(key: KeyPair, holder: PublicKey): String {
        val disclosures = syntheticClaims().map { (name, value) -> b64(json(listOf(reference(), name, value))) }
        val header = mapOf("alg" to "ES256", "typ" to PID_SD_TYPE)
        val payload = credentialFields(PID_TYPE) - "claims" + mapOf(
            "_sd_alg" to "sha-256",
            "_sd" to disclosures.map { b64(sha(it.toByteArray())) }.sorted(),
            "cnf" to mapOf("jwk" to ecJwk(holder)),
        )
        return (listOf(jws(header, payload, key.private)) + disclosures).joinToString("~", postfix = "~")
    }

    private fun credentialFields(type: String) = mapOf(
        "iss" to PID_AUTHORITY, "issuer_name" to PID_ISSUER, "vct" to type,
        "iat" to issuedAt, "exp" to issuedAt + 86_400, "claims" to syntheticClaims(),
    )
}

private fun syntheticClaims() = linkedMapOf(
    "family_name" to SYNTHETIC_HOLDER_FAMILY_NAME,
    "given_name" to SYNTHETIC_HOLDER_GIVEN_NAME,
    "personal_administrative_number" to SYNTHETIC_PERSONAL_ID,
    "birth_date" to SYNTHETIC_BIRTH_DATE,
    "birth_place" to SYNTHETIC_BIRTH_PLACE,
    "nationality" to "BG",
    "sex" to "M",
    "resident_address" to SYNTHETIC_RESIDENT_ADDRESS,
    "document_number" to SYNTHETIC_PID_DOCUMENT_NUMBER,
    "issuance_date" to "2025-05-14",
    "expiry_date" to "2035-05-14",
    "issuing_authority" to SYNTHETIC_ISSUING_AUTHORITY,
    "issuing_country" to "BG",
)

internal fun signed(type: String, body: Map<String, Any>, key: KeyPair) =
    jws(mapOf("alg" to "ES256", "typ" to type), body, key.private)

internal sealed interface StoredCredential {
    val kind: CredentialKind
    fun project(): WalletCredential

    data class Membership(
        val issuer: FullIssuer,
        val issuerSpki: ByteArray,
        val attestations: List<String>,
        val receivedAt: Long = 0,
    ) : StoredCredential {
        override val kind = CredentialKind.MEMBERSHIP

        override fun project(): WalletCredential {
            require(issuer.country == "BG" && attestations.size in 1..2)
            val key = publicKey(issuerSpki)
            if (issuerSpki.contentEquals(DemoMigrationIssuer.verificationKey.encoded)) {
                val claims = attestations.map { DemoMigrationIssuer.project(issuer, verifyJws(it, key, "JWT")) }
                require(claims.distinctBy { it.id }.size == attestations.size)
                return WalletCredential(
                    kind, issuer.issuerName, receivedAt, claims.minOf { it.expiry },
                    mapOf("membership_active" to BooleanDisclosureValue(claims.all { it.active })),
                    batchCount = attestations.size, id = issuer.id,
                )
            }
            val claims = attestations.map { verifyJws(it, key, MEMBERSHIP_TYPE) }
            val first = claims.first()
            require(claims.all {
                it["vct"] == MEMBERSHIP_TYPE && it["iss"] == issuer.id && it["membership_active"] == "true" &&
                    it["iat"] == first["iat"] && it["exp"] == first["exp"]
            })
            require(claims.map { it["jti"] }.toSet().size == attestations.size)
            return WalletCredential(
                kind, issuer.issuerName, first["iat"] as Long, first["exp"] as Long,
                mapOf("membership_active" to BooleanDisclosureValue(true)), batchCount = attestations.size,
                id = issuer.id,
            )
        }
    }

    data class Pid(
        val issuerSpki: ByteArray,
        val mdoc: StoredMdoc,
        val sdJwt: String,
        val holderPrivate: ByteArray,
        val receipt: PidPairActivationReceipt,
    ) : StoredCredential {
        override val kind = CredentialKind.PID

        override fun project(): WalletCredential {
            val key = publicKey(issuerSpki)
            val mdocFields = mdoc.verify(key)
            val sdFields = verifyJws(sdJwt.substringBefore('~'), key, PID_SD_TYPE)
            val mdocClaims = values(mdocFields.claims)
            val sdClaims = values(disclosures().mapValues { (_, value) -> value.second })
            require(mdocClaims == sdClaims && mdocClaims.keys == PID_CLAIMS)
            require(sdFields["vct"] == PID_TYPE && sdFields["iss"] == PID_AUTHORITY && sdFields["issuer_name"] == PID_ISSUER)
            require(mdocFields.from == sdFields["iat"] && mdocFields.until == sdFields["exp"])
            require(digest(mdoc.encoded) == receipt.mdocCredentialDigest && digest(sdJwt.toByteArray()) == receipt.sdJwtCredentialDigest)
            require(mdocFields.holderJkt == receipt.mdocTargetKeyJkt)
            val holderJwk = (sdFields.getValue("cnf") as Map<*, *>)["jwk"] as Map<*, *>
            require(b64(sha(json(holderJwk))) == receipt.sdJwtTargetKeyJkt)
            requireHolderKeyMatch(holderPrivate, ecPublicKeyFromJwk(holderJwk))
            return WalletCredential(
                kind, sdFields.getValue("issuer_name") as String, sdFields.getValue("iat") as Long,
                minOf(sdFields.getValue("exp") as Long, receipt.expiresAt), sdClaims,
                mapOf(PidFormat.PID_MDOC to mdocClaims, PidFormat.PID_SD_JWT_VC to sdClaims), receipt.receiptDigest,
            )
        }

        fun present(fields: Set<String>, nonce: String, audience: String, now: Long): String {
            val disclosed = disclosures().filterKeys { it in fields }
            require(disclosed.keys == fields)
            val prefix = (listOf(sdJwt.substringBefore('~')) + disclosed.values.map { it.first }).joinToString("~", postfix = "~")
            val binding = jws(
                mapOf("alg" to "ES256", "typ" to "kb+jwt"),
                mapOf("aud" to audience, "nonce" to nonce, "iat" to now, "sd_hash" to b64(sha(prefix.toByteArray()))),
                privateKey(holderPrivate),
            )
            return prefix + binding
        }

        private fun disclosures(): Map<String, Pair<String, String>> {
            val parts = sdJwt.split('~')
            require(parts.last().isEmpty())
            val signed = verifyJws(parts.first(), publicKey(issuerSpki), PID_SD_TYPE)
            val disclosures = parts.subList(1, parts.lastIndex)
            require(signed["_sd_alg"] == "sha-256")
            require(disclosures.map { b64(sha(it.toByteArray())) }.sorted() == signed["_sd"])
            return disclosures.associateWith { encoded ->
                SyntheticDisclosure.decode(encoded)
            }.map { (encoded, disclosure) -> disclosure.first to (encoded to disclosure.second) }.toMap()
        }

        private fun values(fields: Map<*, *>): Map<String, DisclosureValue> {
            val ordered = linkedMapOf<String, DisclosureValue>()
            for (claim in PID_CLAIMS) {
                fields[claim]?.let { ordered[claim] = TextDisclosureValue(it as String) }
            }
            for ((key, value) in fields) {
                val id = key as String
                if (id !in ordered) ordered[id] = TextDisclosureValue(value as String)
            }
            return ordered
        }
    }

    data class Age(
        val issuerSpki: ByteArray,
        val credentials: List<String>,
        val privateKeys: List<ByteArray>,
        val holderPublicKeys: List<ByteArray> = emptyList(),
        val ageMdocs: List<ByteArray> = emptyList(),
    ) : StoredCredential {
        override val kind = CredentialKind.AGE

        fun verifiedCredentials(): List<Map<String, Any>> {
            val key = publicKey(issuerSpki)
            val verified = credentials.map { verifyJws(it, key, "synthetic-age-attestation") }
            require(verified.size == ProofOfAgeContract.KEY_COUNT && privateKeys.size == verified.size)
            val first = verified.first()
            val shared = setOf("issuer", "vct", "iat", "exp", "age_over_18", "generation")
            require(verified.all { fields -> fields.filterKeys { it in shared } == first.filterKeys { it in shared } })
            require(first["vct"] == AGE_TYPE && first["age_over_18"] == "true")
            require(verified.map { it.getValue("jkt") }.toSet().size == verified.size)
            require(verified.map { it.getValue("ordinal") } == verified.indices.map(Int::toLong))
            return verified
        }

        fun generation(verified: List<Map<String, Any>>) = PoaGeneration(
            verified.first().getValue("generation") as Long, verified.map { it.getValue("status") as String },
            verified.indices.associateWith {
                if (privateKeys[it].isEmpty()) PoolEntryState.CONSUMED else PoolEntryState.AVAILABLE
            }.toMutableMap(),
        )

        override fun project(): WalletCredential {
            val verified = verifiedCredentials()
            val first = verified.first()
            val pool = ProofOfAgeGenerationStore(generation(verified))
            val available = privateKeys.count { it.isNotEmpty() }
            return WalletCredential(
                kind, first.getValue("issuer") as String, first.getValue("iat") as Long,
                first.getValue("exp") as Long, mapOf(DisclosureMinimizer.AGE_ATTRIBUTE to BooleanDisclosureValue(true)),
                generation = pool.snapshot(), batchCount = verified.size, remainingCount = available,
            )
        }
    }

    data class Mdl(
        val issuerSpki: ByteArray,
        val mdoc: StoredMdoc,
        val holderPrivate: ByteArray,
    ) : StoredCredential {
        override val kind = CredentialKind.MDL

        override fun project(): WalletCredential {
            val verified = mdoc.verify(publicKey(issuerSpki), MDL_DOC_TYPE, MDL_CLAIMS)
            requireHolderKeyMatch(holderPrivate, verified.devicePublicKey)
            val ordered = linkedMapOf<String, DisclosureValue>()
            for (key in MDL_CLAIMS) {
                ordered[key] = TextDisclosureValue(verified.claims.getValue(key))
            }
            return WalletCredential(kind, MDL_ISSUER, verified.from, verified.until, ordered)
        }

        fun present(fields: Set<String>, nonce: String, audience: String): ByteArray =
            mdoc.presentSelective(fields, privateKey(holderPrivate), nonce, audience, MDL_DOC_TYPE)
    }

    data class Ehic(
        val issuerSpki: ByteArray,
        val sdJwt: String,
        val holderPrivate: ByteArray,
    ) : StoredCredential {
        override val kind = CredentialKind.EHIC

        override fun project(): WalletCredential {
            val key = publicKey(issuerSpki)
            val sdFields = verifyJws(sdJwt.substringBefore('~'), key, SD_JWT_TYPE)
            val decoded = disclosures()
            val ordered = linkedMapOf<String, DisclosureValue>()
            for (claim in EHIC_CLAIMS) {
                ordered[claim] = TextDisclosureValue(decoded.getValue(claim).second)
            }
            require(decoded.keys == EHIC_CLAIMS)
            require(sdFields["vct"] == EHIC_TYPE && sdFields["iss"] == EHIC_AUTHORITY && sdFields["issuer_name"] == EHIC_ISSUER)
            val holderJwk = (sdFields.getValue("cnf") as Map<*, *>)["jwk"] as Map<*, *>
            val holderPublic = ecPublicKeyFromJwk(holderJwk)
            requireHolderKeyMatch(holderPrivate, holderPublic)
            return WalletCredential(
                kind, sdFields.getValue("issuer_name") as String,
                sdFields.getValue("iat") as Long, sdFields.getValue("exp") as Long,
                ordered,
            )
        }

        fun present(fields: Set<String>, nonce: String, audience: String, now: Long): String {
            val disclosed = disclosures().filterKeys { it in fields }
            require(disclosed.keys == fields)
            val prefix = (listOf(sdJwt.substringBefore('~')) + disclosed.values.map { it.first }).joinToString("~", postfix = "~")
            val binding = jws(
                mapOf("alg" to "ES256", "typ" to "kb+jwt"),
                mapOf("aud" to audience, "nonce" to nonce, "iat" to now, "sd_hash" to b64(sha(prefix.toByteArray()))),
                privateKey(holderPrivate),
            )
            return prefix + binding
        }

        private fun disclosures(): Map<String, Pair<String, String>> {
            val parts = sdJwt.split('~')
            require(parts.last().isEmpty())
            val signed = verifyJws(parts.first(), publicKey(issuerSpki), SD_JWT_TYPE)
            val disclosures = parts.subList(1, parts.lastIndex)
            require(signed["_sd_alg"] == "sha-256")
            require(disclosures.map { b64(sha(it.toByteArray())) }.sorted() == signed["_sd"])
            return disclosures.associateWith { encoded ->
                SyntheticDisclosure.decode(encoded)
            }.map { (encoded, disclosure) -> disclosure.first to (encoded to disclosure.second) }.toMap()
        }
    }
}

internal fun issueMdl(at: Long): StoredCredential.Mdl {
    val issuer = p256()
    val holder = p256()
    val claims = linkedMapOf(
        "family_name" to SYNTHETIC_HOLDER_FAMILY_NAME,
        "given_name" to SYNTHETIC_HOLDER_GIVEN_NAME,
        "birth_date" to SYNTHETIC_BIRTH_DATE,
        "birth_place" to SYNTHETIC_BIRTH_PLACE,
        "personal_administrative_number" to SYNTHETIC_PERSONAL_ID,
        "document_number" to SYNTHETIC_MDL_DOCUMENT_NUMBER,
        "driving_privileges" to "AM, B1, B",
        "issue_date" to "2022-06-01",
        "expiry_date" to "2032-06-01",
        "issuing_authority" to SYNTHETIC_ISSUING_AUTHORITY,
        "issuing_country" to "BG",
        "un_distinguishing_sign" to "BG",
    )
    val mdoc = StoredMdoc.issue(issuer, holder.public, claims, at, at + 86_400, MDL_DOC_TYPE)
    return StoredCredential.Mdl(issuer.public.encoded, mdoc, holder.private.encoded).also { it.project() }
}

internal fun issueEhic(at: Long): StoredCredential.Ehic {
    val issuer = p256()
    val holder = p256()
    val claims = linkedMapOf(
        "family_name" to SYNTHETIC_HOLDER_FAMILY_NAME,
        "given_name" to SYNTHETIC_HOLDER_GIVEN_NAME,
        "birth_date" to SYNTHETIC_BIRTH_DATE,
        "personal_administrative_number" to SYNTHETIC_PERSONAL_ID,
        "authentic_source" to EHIC_AUTHENTIC_SOURCE_CODE,
        "document_number" to SYNTHETIC_EHIC_DOCUMENT_NUMBER,
        "starting_date" to "2026-01-01",
        "ending_date" to "2028-01-01",
        "issuing_country" to "BG",
    )
    val disclosures = claims.map { (name, value) -> b64(json(listOf(reference(), name, value))) }
    val header = mapOf("alg" to "ES256", "typ" to SD_JWT_TYPE)
    val payload = mapOf(
        "iss" to EHIC_AUTHORITY,
        "issuer_name" to EHIC_ISSUER,
        "vct" to EHIC_TYPE,
        "iat" to at,
        "exp" to at + 86_400,
        "_sd_alg" to "sha-256",
        "_sd" to disclosures.map { b64(sha(it.toByteArray())) }.sorted(),
        "cnf" to mapOf("jwk" to ecJwk(holder.public)),
    )
    val sdJwt = (listOf(jws(header, payload, issuer.private)) + disclosures).joinToString("~", postfix = "~")
    return StoredCredential.Ehic(issuer.public.encoded, sdJwt, holder.private.encoded).also { it.project() }
}

private object SyntheticDisclosure {
    fun decode(encoded: String): Pair<String, String> {
        val value = SyntheticCorePrimitives.decode(unb64(encoded)) as List<*>
        require(value.size == 3 && unb64(value[0] as String).size == 16)
        return (value[1] as String) to (value[2] as String)
    }
}

internal fun issueAge(at: Long): Pair<StoredCredential.Age, PoaEpochSnapshot> {
    val keyPairs = List(ProofOfAgeContract.KEY_COUNT) { p256() }
    val keys = keyPairs.mapIndexed { index, key -> PoaTargetKey(index, thumbprint(key.public)) }
    val keyBytes = keyPairs.map { it.private.encoded }
    val issuer = p256()
    val epochId = reference()
    val run = reference()
    val family = thumbprint(p256().public)
    val epoch = ProofOfAgeEpochClient(
        PoaEpochKind.INITIAL, epochId, run, thumbprint(p256().public), family, keys, EphemeralProtocolSecrets(keyBytes), 180,
    )
    fun pad(inner: ByteArray, size: Int) = BgowPadV1.encode(inner, size, OsCsprng.next(size - 12 - inner.size))
    try {
        // The provider derives the predicate; no birth date enters the wallet response or store.
        val adult = java.time.LocalDate.of(1990, 5, 14).plusYears(18) <= java.time.Instant.ofEpochSecond(at)
            .atOffset(java.time.ZoneOffset.UTC).toLocalDate()
        val issuerCertificate = SyntheticCorePrimitives.certificate(issuer.public, reader = false).leafDer
        val ageMdocs = keyPairs.map { StoredMdoc.issueAgeOnly(issuer, issuerCertificate, it.public, adult, at, at + 86_400) }
        val issued = keys.map { target ->
            signed("synthetic-age-attestation", mapOf(
                "issuer" to AGE_ISSUER, "vct" to AGE_TYPE, "iat" to at, "exp" to at + 86_400,
                "age_over_18" to adult.toString(), "generation" to 1, "status" to reference(),
                "jkt" to target.jkt, "ordinal" to target.ordinal, "mdoc_sha256" to digest(ageMdocs[target.ordinal]),
            ), issuer)
        }
        val batchRequest = pad(json(keys.map { it.jkt }), ProofOfAgeContract.BATCH_REQUEST_BYTES)
        check(BgowPadV1.decode(batchRequest, ProofOfAgeContract.BATCH_REQUEST_BYTES).contentEquals(json(keys.map { it.jkt })))
        val batchResponse = pad(json(issued), ProofOfAgeContract.BATCH_RESPONSE_BYTES)
        ProofOfAgeContract.initialLegs.forEachIndexed { index, leg ->
            val batch = leg == PoaLeg.SVC_ATTEST_CREDENTIAL
            val request = if (batch) batchRequest else json(listOf(epochId, leg.name))
            val response = if (batch) batchResponse else signed("synthetic-poa-leg", mapOf("leg" to leg.name, "epoch" to epochId), issuer).toByteArray()
            epoch.submit(
                PoaExchange(leg, epochId, run, family, keys, 179L - index, request, response, digest(sha(request) + sha(response))),
                PoaExchangeOutcome.SUCCESS,
            )
        }
        val decoded = SyntheticCorePrimitives.decode(
            BgowPadV1.decode(batchResponse, ProofOfAgeContract.BATCH_RESPONSE_BYTES),
        ) as List<*>
        val result = StoredCredential.Age(issuer.public.encoded, decoded.map { it as String }, keyBytes, keyPairs.map { it.public.encoded }, ageMdocs)
        result.project()
        check(epoch.state == PoaEpochState.COMMITTED)
        return result to epoch.snapshot()
    } finally {
        epoch.terminate()
    }
}
