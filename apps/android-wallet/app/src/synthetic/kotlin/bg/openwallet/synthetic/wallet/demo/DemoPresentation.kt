package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal const val RP_ID = "rp-syn-egov-login"
internal const val RP_AUTHORITY = "e-gov.bg-open-wallet.test"
internal const val RP_PROTOCOL_ORIGIN = "https://egov-login.rp.bg-open-wallet.test"
internal const val RP_NAME = "Synthetic e-Gov Portal"
internal const val RP_PURPOSE = "identity_authentication"
internal const val RP_CONTROLLER = "synthetic_e_government"
internal const val MDL_RP_ID = "rp-syn-car-rental"
internal const val MDL_RP_AUTHORITY = "car-rental.bg-open-wallet.test"
internal const val MDL_RP_ORIGIN = "https://car-rental.rp.bg-open-wallet.test"
internal const val MDL_RP_NAME = "Synthetic EU Car Rental"
internal const val MDL_RP_PURPOSE = "car_rental_licence_check"
internal const val MDL_RP_CONTROLLER = "synthetic_car_rental"
internal const val EHIC_RP_ID = "rp-syn-eu-clinic"
internal const val EHIC_RP_AUTHORITY = "eu-clinic.bg-open-wallet.test"
internal const val EHIC_RP_ORIGIN = "https://eu-clinic.rp.bg-open-wallet.test"
internal const val EHIC_RP_NAME = "Synthetic EU Emergency Clinic"
internal const val EHIC_RP_PURPOSE = "eu_emergency_medical_care"
internal const val EHIC_RP_CONTROLLER = "synthetic_eu_clinic"
internal const val BROWSER_ORIGIN = "https://browser-handoff.bg-open-wallet.test"
internal const val INTERMEDIARY_PURPOSE = "route_identity_request"
internal val BROWSER_INTERMEDIARY = HistoryIntermediary(
    "synthetic-browser-intermediary", "Synthetic Civic Intermediary", BROWSER_ORIGIN,
)
internal const val RP_LAWFUL_BASIS = "NOT_APPLICABLE_SYNTHETIC"
internal const val REPORT_AUTHORITY = "Synthetic Bulgarian Data Protection Authority"
internal val REPORT_SUPERVISOR = SupervisingAuthority(REPORT_AUTHORITY, "BG", "https://rights.bg-open-wallet.test")

internal interface DemoDisclosureSession {
    val requestReference: String
    fun submit(id: String, chosen: Set<String>): Pair<DisclosureResult, LocalHistoryRecord>
    fun deny(id: String): LocalHistoryRecord
}

/** In-process relying party. Core pins the wire authority; the registered display authority is separate. */
internal class DemoPresentation(private val pid: StoredCredential.Pid, private val now: () -> Long) : DemoDisclosureSession {
    private val partyKey = p256()
    private val registryKey = p256()
    private val responseKey = p256()
    private val chain = SyntheticCorePrimitives.certificate(partyKey.public, reader = true)
    private val client = OnlinePresentationClient()
    override val requestReference = reference()
    private val nonce = reference(32)
    private val state = reference(32)
    private val responseKeyId = reference()
    private val issuedAt = now()
    private var validated: ValidatedOpenId4VpRequest? = null
    private var policyDigest: String? = null
    private val registration = mapOf(
        "display_authority" to RP_AUTHORITY,
        "purpose" to RP_PURPOSE,
        "controller" to RP_CONTROLLER,
        "recipients" to listOf(RP_AUTHORITY),
        "retention_seconds" to 0L,
        "lawful_basis" to RP_LAWFUL_BASIS,
    )
    private var browser: BrowserHandoff? = null
    private val party = HistoryParty(RP_ID, "relying-party", RP_NAME, "https://$RP_AUTHORITY", "BG")

    fun fetch(scenario: RequestScenario): DisclosureRequest {
        val leafHash = sha(chain.leafDer)
        val clientId = "x509_hash:${b64(leafHash)}"
        val prefix = "$RP_PROTOCOL_ORIGIN/oid4vp/response/"
        val aki = sha(pid.issuerSpki).copyOf(20)
        val projection = SignedRelyingPartyProjection(
            RP_ID, "egov-login", "egov-login-primary", RP_PURPOSE, "rp-policy-v1",
            prefix, PID_DISCLOSURE_CLAIMS, aki, digest(chain.leafDer), digest(partyKey.public.encoded),
            issuedAt - 5, issuedAt + 600, AccessCertificateStatus.CURRENT, registryKey.public, byteArrayOf(),
        )
        val projectionFields = mapOf(
            "allowed_attributes" to projection.allowedAttributes.sorted(),
            "certificate_status" to projection.certificateStatus.name,
            "domain" to "BGOW_SIGNED_RP_PROJECTION_V1",
            "intended_use" to projection.intendedUse,
            "leaf_der_sha256" to projection.leafDerSha256,
            "leaf_spki_sha256" to projection.leafSpkiSha256,
            "pid_authority_key_identifier" to b64(aki),
            "policy_version" to projection.policyVersion,
            "response_uri_prefix" to prefix,
            "rp_id" to projection.rpId, "service_id" to projection.serviceId,
            "service_instance_id" to projection.serviceInstanceId,
            "valid_from" to projection.validFrom, "valid_until" to projection.validUntil,
        )
        val projectionSignature = SyntheticCorePrimitives.sign(registryKey.private, json(projectionFields))
        val root = if (scenario == RequestScenario.UNTRUSTED) {
            SyntheticCorePrimitives.certificate(p256().public, reader = true).rootDer
        } else chain.rootDer
        val trust = OpenId4VpTrust(root, projection.copy(signature = projectionSignature))
        val mediated = scenario in setOf(RequestScenario.BROWSER, RequestScenario.INTERMEDIARY_MISMATCH)
        val actor = if (mediated) mapOf(
            "profile" to "synthetic-browser-intermediary-v1", "origin" to BROWSER_ORIGIN,
            "intermediary" to BROWSER_INTERMEDIARY.identifier, "intermediary_name" to BROWSER_INTERMEDIARY.name,
            "intermediary_contact" to BROWSER_INTERMEDIARY.contact, "intermediary_purpose" to INTERMEDIARY_PURPOSE,
            "intermediary_claims" to listOf("given_name"),
            "rp_claims" to listOf("family_name", "personal_administrative_number"),
        ) else emptyMap()
        val admitted = registration + actor
        val policy = signed("synthetic-rp-registration", admitted + ("leaf_digest" to digest(chain.leafDer)), registryKey)
        val requestedPolicy = when (scenario) {
            RequestScenario.OUTSIDE_REGISTRATION -> registration + ("purpose" to "unregistered_marketing")
            RequestScenario.EXCESSIVE_RETENTION -> registration + ("retention_seconds" to 86_400L)
            RequestScenario.INTERMEDIARY_MISMATCH -> admitted + ("origin" to "https://unbound.bg-open-wallet.test")
            else -> admitted
        }
        val metadata = mapOf(
            "encrypted_response_enc_values_supported" to
                if (scenario == RequestScenario.DOWNGRADE) listOf("none") else listOf("A256GCM", "A128GCM"),
            "jwks" to mapOf("keys" to listOf(ecJwk(responseKey.public) + mapOf(
                "alg" to "ECDH-ES", "kid" to responseKeyId, "use" to "enc",
            ))),
            "vp_formats_supported" to mapOf("dc+sd-jwt" to mapOf(
                "kb-jwt_alg_values" to listOf("ES256"), "sd-jwt_alg_values" to listOf("ES256"),
            )),
        )
        val dcql = mapOf("credentials" to listOf(mapOf(
            "id" to "pid", "format" to "dc+sd-jwt", "meta" to mapOf("vct_values" to listOf(PID_TYPE)),
            "claims" to PID_DISCLOSURE_CLAIMS.sorted().map { mapOf("id" to it, "path" to listOf(it)) },
            "trusted_authorities" to listOf(mapOf("type" to "aki", "values" to listOf(b64(aki)))),
        )))
        val jar = jws(
            mapOf("alg" to "ES256", "typ" to "oauth-authz-req+jwt", "x5c" to listOf(Base64.getEncoder().encodeToString(chain.leafDer))),
            mapOf(
                "aud" to "https://self-issued.me/v2", "client_id" to clientId, "client_metadata" to metadata,
                "dcql_query" to dcql, "iat" to issuedAt, "exp" to issuedAt + 300, "nonce" to nonce, "state" to state,
                "response_mode" to "direct_post.jwt", "response_type" to "vp_token", "response_uri" to "$prefix$requestReference",
                "synthetic_registration_request" to requestedPolicy,
            ),
            partyKey.private,
        )
        val uri = "$RP_PROTOCOL_ORIGIN/oid4vp/request/$requestReference"
        val request = try {
            val result = client.fetch(uri, clientId, jar.toByteArray(), trust, now())
            check(result.status == PresentationFetchStatus.OK)
            OpenId4VpRequestValidator.validate(uri, clientId, result.body, trust, now())
        } catch (refusal: OpenId4VpRefusal) {
            return DisclosureRequest.Refusal(DisclosureIssue.CORE_REFUSAL, refusal.reason)
        }
        val signedRegistration = verifyJws(policy, registryKey.public, "synthetic-rp-registration")
        val signedRequest = verifyJws(jar, chain.leaf().publicKey, "oauth-authz-req+jwt")
            .getValue("synthetic_registration_request") as Map<*, *>
        check(signedRegistration["leaf_digest"] == digest(chain.leafDer))
        if (signedRegistration["retention_seconds"] != signedRequest["retention_seconds"]) {
            return DisclosureRequest.Refusal(DisclosureIssue.RETENTION_MISMATCH)
        }
        if (mediated && (signedRegistration - "leaf_digest" != signedRequest)) {
            return DisclosureRequest.Refusal(DisclosureIssue.INTERMEDIARY_UNVERIFIED)
        }
        if (signedRegistration - "leaf_digest" != signedRequest || signedRegistration["purpose"] != projection.intendedUse) {
            return DisclosureRequest.Refusal(DisclosureIssue.OUTSIDE_REGISTRATION)
        }
        if (mediated) {
            val relay = (signedRequest["intermediary_claims"] as List<*>).filterIsInstance<String>().toSet()
            val rp = (signedRequest["rp_claims"] as List<*>).filterIsInstance<String>().toSet()
            check(relay.intersect(rp).isEmpty() && relay + rp == request.requestedClaims)
            browser = BrowserHandoff(BROWSER_ORIGIN, BROWSER_INTERMEDIARY, INTERMEDIARY_PURPOSE, rp, relay)
        }
        validated = request
        policyDigest = digest(policy.toByteArray() + sha(jar.toByteArray()))
        return DisclosureRequest.Consent(
            requestReference, signedRegistration.getValue("display_authority") as String,
            signedRegistration.getValue("purpose") as String, signedRegistration.getValue("controller") as String,
            (signedRegistration.getValue("recipients") as List<*>).map { it as String },
            signedRegistration.getValue("retention_seconds") as Long, signedRegistration.getValue("lawful_basis") as String,
            pid.project().claims.filterKeys { it in request.requestedClaims }, browser,
        )
    }

    override fun submit(id: String, chosen: Set<String>): Pair<DisclosureResult, LocalHistoryRecord> {
        val request = requireNotNull(validated)
        val at = now()
        require(id == requestReference && DisclosureSelection(request.requestedClaims).allows(chosen))
        if (at >= request.expiresAt || at >= pid.project().validUntil) throw DisclosureExpired()
        val digest = requireNotNull(policyDigest)
        val authorization = DisclosureAuthorization(reference(), digest, chosen, at, at + 60, true)
        val minimized = client.authorize(LocalDisclosureCache(pid.receipt, digest, pid.project().claims), request.requestedClaims,
            PID_DISCLOSURE_CLAIMS, authorization, at)
        val recipientClaims = browser?.let { handoff ->
            minimized.attributes.keys.intersect(handoff.relyingPartyClaims)
        } ?: minimized.attributes.keys
        val presentation = pid.present(recipientClaims, request.nonce, request.clientId, at)
        val encrypted = client.encryptResponse(presentation)
        acceptAtSyntheticPortal(encrypted, presentation, recipientClaims)
        client.acceptResponse(digest(encrypted))
        val record = history(authorization, minimized)
        client.terminate()
        return DisclosureResult(recipientClaims.toSet(), encrypted) to record
    }

    override fun deny(id: String): LocalHistoryRecord {
        require(id == requestReference)
        val claims = requireNotNull(validated).requestedClaims
        // Denial has no core authorization object. Store the canonical refusal with only claim identifiers.
        return LocalHistoryRecord(
            HistoryEnvelope(reference(), utc(now()), TransactionType.Presentation, TransactionResult.NotCompleted),
            PresentationPayload(
                party, browser != null, browser?.intermediary, "$RP_PROTOCOL_ORIGIN/registration", purposes(),
                listOf("$RP_PROTOCOL_ORIGIN/privacy"), REPORT_SUPERVISOR, listOf(PID_TYPE), claims.sorted(),
                emptyList(), "user_denied",
            ),
        )
    }

    private fun history(auth: DisclosureAuthorization, disclosed: MinimizedDisclosure) =
        LocalHistoryWriters.onlinePresentation(
            reference(), utc(now()), requireNotNull(client.state), auth, disclosed, party, browser?.intermediary,
            "$RP_PROTOCOL_ORIGIN/registration", purposes(), listOf("$RP_PROTOCOL_ORIGIN/privacy"),
            REPORT_SUPERVISOR, listOf(PID_TYPE), null,
        )

    fun intermediaryRefusal() = LocalHistoryRecord(
        HistoryEnvelope(reference(), utc(now()), TransactionType.Presentation, TransactionResult.NotCompleted),
        PresentationPayload(
            party, true, BROWSER_INTERMEDIARY, "$RP_PROTOCOL_ORIGIN/registration", listOf(RP_PURPOSE, INTERMEDIARY_PURPOSE),
            listOf("$RP_PROTOCOL_ORIGIN/privacy", "$BROWSER_ORIGIN/privacy"), REPORT_SUPERVISOR, listOf(PID_TYPE),
            PID_DISCLOSURE_CLAIMS.sorted(), emptyList(), DisclosureIssue.INTERMEDIARY_UNVERIFIED.name,
        ),
    )

    private fun purposes() = listOfNotNull(RP_PURPOSE, browser?.intermediaryPurpose)

    private fun acceptAtSyntheticPortal(compact: ByteArray, presentation: String, expectedClaims: Set<String>) {
        val disclosures = presentation.split('~').drop(1).dropLast(1)
        val disclosedNames = disclosures.map { entry ->
            val decoded = String(unb64(entry), Charsets.UTF_8)
            val match = Regex("""^\[[^,]+,"([^"]+)",.*]$""").matchEntire(decoded)
                ?: error("malformed SD-JWT disclosure")
            match.groupValues[1]
        }.toSet()
        require(disclosedNames == expectedClaims) { "disclosed claims do not match recipient scope" }
        val parts = compact.toString(Charsets.US_ASCII).split('.')
        require(parts.size == 5 && parts[1].isEmpty())
        val header = objectOf(unb64(parts[0]))
        require(header["alg"] == "ECDH-ES" && header["enc"] == "A256GCM")
        require(header["kid"] == responseKeyId) { "JWE kid mismatch" }
        val apvBytes = unb64(header.getValue("apv") as String)
        require(apvBytes.contentEquals(nonce.toByteArray(Charsets.UTF_8))) { "JWE apv nonce mismatch" }
        val iv = unb64(parts[2])
        require(iv.size == 12) { "JWE IV must be 96 bits" }
        val ciphertext = unb64(parts[3])
        val tag = unb64(parts[4])
        require(tag.size == 16) { "JWE tag must be 128 bits" }
        val epk = header.getValue("epk") as Map<*, *>
        val curve = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val point = ECPoint(BigInteger(1, unb64(epk["x"] as String)), BigInteger(1, unb64(epk["y"] as String)))
        val peer = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, curve))
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(responseKey.private)
            doPhase(peer, true)
            generateSecret()
        }
        fun lengthPrefix(value: ByteArray) = ByteBuffer.allocate(4).putInt(value.size).array() + value
        val contentKey = sha(byteArrayOf(0, 0, 0, 1) + shared + lengthPrefix("A256GCM".toByteArray()) +
            lengthPrefix(unb64(header.getValue("apu") as String)) + lengthPrefix(apvBytes) +
            ByteBuffer.allocate(4).putInt(256).array())
        try {
            val plaintext = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(contentKey, "AES"), GCMParameterSpec(128, iv))
                updateAAD(parts[0].toByteArray())
                doFinal(ciphertext + tag)
            }
            try {
                val decoded = objectOf(plaintext)
                require(decoded["state"] == state && decoded["vp_token"] == mapOf("pid" to listOf(presentation)))
            } finally {
                plaintext.fill(0)
            }
        } finally {
            shared.fill(0)
            contentKey.fill(0)
        }
    }
}

/** Selective-disclosure relying party session for mDL (ISO 18013-5 mDoc) and EHIC (SD-JWT VC). */
internal class DemoSelectivePresentation(
    private val credential: StoredCredential,
    private val now: () -> Long,
) : DemoDisclosureSession {
    private val partyKey = p256()
    private val responseKey = p256()
    private val chain = SyntheticCorePrimitives.certificate(partyKey.public, reader = true)
    override val requestReference = reference()
    private val nonce = reference(32)
    private val state = reference(32)
    private val responseKeyId = reference()
    private val issuedAt = now()
    private val expiresAt = issuedAt + 300

    private val isMdl = credential is StoredCredential.Mdl
    private val rpAuthority = if (isMdl) MDL_RP_AUTHORITY else EHIC_RP_AUTHORITY
    private val rpOrigin = if (isMdl) MDL_RP_ORIGIN else EHIC_RP_ORIGIN
    private val rpPurpose = if (isMdl) MDL_RP_PURPOSE else EHIC_RP_PURPOSE
    private val rpController = if (isMdl) MDL_RP_CONTROLLER else EHIC_RP_CONTROLLER
    private val credentialType = if (isMdl) MDL_DOC_TYPE else EHIC_TYPE
    private val requestedClaims = if (isMdl) MDL_DISCLOSURE_CLAIMS else EHIC_DISCLOSURE_CLAIMS
    private val vpKey = if (isMdl) "mdl" else "ehic"
    private val party = if (isMdl) {
        HistoryParty(MDL_RP_ID, "relying-party", MDL_RP_NAME, "https://$MDL_RP_AUTHORITY", "BG")
    } else {
        HistoryParty(EHIC_RP_ID, "relying-party", EHIC_RP_NAME, "https://$EHIC_RP_AUTHORITY", "BG")
    }
    private val clientId = "x509_hash:${b64(sha(chain.leafDer))}"
    private var fetched = false

    fun fetch(): DisclosureRequest {
        val leaf = chain.leaf()
        val root = chain.root()
        root.verify(root.publicKey)
        leaf.verify(root.publicKey)
        val dcql = mapOf("credentials" to listOf(mapOf(
            "id" to vpKey,
            "format" to if (isMdl) "mso_mdoc" else SD_JWT_TYPE,
            "meta" to if (isMdl) mapOf("doctype_value" to MDL_DOC_TYPE) else mapOf("vct_values" to listOf(EHIC_TYPE)),
            "claims" to requestedClaims.sorted().map { mapOf("id" to it, "path" to listOf(it)) },
        )))
        val jar = jws(
            mapOf("alg" to "ES256", "typ" to "oauth-authz-req+jwt", "x5c" to listOf(Base64.getEncoder().encodeToString(chain.leafDer))),
            mapOf(
                "aud" to "https://self-issued.me/v2", "client_id" to clientId, "dcql_query" to dcql,
                "iat" to issuedAt, "exp" to expiresAt, "nonce" to nonce, "state" to state,
                "response_mode" to "direct_post.jwt", "response_type" to "vp_token",
                "response_uri" to "$rpOrigin/oid4vp/response/$requestReference",
            ),
            partyKey.private,
        )
        val verifiedJar = verifyJws(jar, leaf.publicKey, "oauth-authz-req+jwt")
        require(verifiedJar["client_id"] == clientId && verifiedJar["nonce"] == nonce && verifiedJar["state"] == state)
        val projected = credential.project()
        val orderedClaims = linkedMapOf<String, DisclosureValue>()
        for (claim in requestedClaims) {
            orderedClaims[claim] = projected.claims.getValue(claim)
        }
        fetched = true
        return DisclosureRequest.Consent(
            requestReference, rpAuthority, rpPurpose, rpController,
            listOf(rpAuthority), 0L, RP_LAWFUL_BASIS, orderedClaims,
        )
    }

    override fun submit(id: String, chosen: Set<String>): Pair<DisclosureResult, LocalHistoryRecord> {
        require(fetched && id == requestReference && DisclosureSelection(requestedClaims).allows(chosen))
        val at = now()
        val projected = credential.project()
        if (at >= expiresAt || at >= projected.validUntil) throw DisclosureExpired()
        val presentationToken = when (credential) {
            is StoredCredential.Mdl -> b64(credential.present(chosen, nonce, clientId))
            is StoredCredential.Ehic -> credential.present(chosen, nonce, clientId, at)
            else -> error("Unsupported credential for selective presentation")
        }
        val encrypted = encryptResponse(presentationToken)
        verifyAtRelyingParty(encrypted, chosen, at)
        fetched = false
        val record = LocalHistoryRecord(
            HistoryEnvelope(reference(), utc(at), TransactionType.Presentation, TransactionResult.Completed),
            PresentationPayload(
                party, false, null, "$rpOrigin/registration", listOf(rpPurpose),
                listOf("$rpOrigin/privacy"), REPORT_SUPERVISOR, listOf(credentialType),
                chosen.sorted(), chosen.sorted(), null,
            ),
        )
        return DisclosureResult(chosen.toSet(), encrypted) to record
    }

    override fun deny(id: String): LocalHistoryRecord {
        require(fetched && id == requestReference)
        fetched = false
        return LocalHistoryRecord(
            HistoryEnvelope(reference(), utc(now()), TransactionType.Presentation, TransactionResult.NotCompleted),
            PresentationPayload(
                party, false, null, "$rpOrigin/registration", listOf(rpPurpose),
                listOf("$rpOrigin/privacy"), REPORT_SUPERVISOR, listOf(credentialType),
                requestedClaims.sorted(), emptyList(), "user_denied",
            ),
        )
    }

    private fun encryptResponse(presentationToken: String): ByteArray {
        val ephemeral = p256()
        val apu = OsCsprng.next(16)
        val iv = OsCsprng.next(12)
        val apv = nonce.toByteArray(Charsets.UTF_8)
        val protected = b64(json(mapOf(
            "alg" to "ECDH-ES", "apu" to b64(apu), "apv" to b64(apv), "enc" to "A256GCM",
            "epk" to ecJwk(ephemeral.public), "kid" to responseKeyId,
        )))
        val plaintext = json(mapOf("state" to state, "vp_token" to mapOf(vpKey to listOf(presentationToken))))
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(responseKey.public, true)
            generateSecret()
        }
        val cek = deriveA256GcmKey(shared, apu, apv)
        return try {
            val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
                updateAAD(protected.toByteArray(Charsets.US_ASCII))
                doFinal(plaintext)
            }
            val ciphertext = encrypted.copyOfRange(0, encrypted.size - 16)
            val tag = encrypted.copyOfRange(encrypted.size - 16, encrypted.size)
            "$protected..${b64(iv)}.${b64(ciphertext)}.${b64(tag)}".toByteArray(Charsets.US_ASCII)
        } finally {
            plaintext.fill(0)
            shared.fill(0)
            cek.fill(0)
        }
    }

    private fun verifyAtRelyingParty(compact: ByteArray, expectedClaims: Set<String>, at: Long) {
        val decoded = decryptSelectiveJwe(compact, responseKey.private, responseKeyId, nonce)
        require(decoded["state"] == state)
        val vpToken = decoded.getValue("vp_token") as Map<*, *>
        val token = (vpToken[vpKey] as List<*>).single() as String
        when (credential) {
            is StoredCredential.Mdl -> {
                val disclosed = StoredMdoc.verifySelectivePresentation(
                    unb64(token),
                    bg.openwallet.synthetic.wallet.publicKey(credential.issuerSpki),
                    credential.mdoc.issuerRoot,
                    MDL_DOC_TYPE,
                    expectedClaims,
                    nonce,
                    clientId,
                    at,
                )
                require(disclosed.keys == expectedClaims)
            }
            is StoredCredential.Ehic -> {
                verifyEhicSelectivePresentation(
                    token = token,
                    issuerPublicKey = bg.openwallet.synthetic.wallet.publicKey(credential.issuerSpki),
                    expectedClaims = expectedClaims,
                    expectedNonce = nonce,
                    expectedClientId = clientId,
                    now = at,
                )
            }
            else -> error("Unsupported credential")
        }
    }

    private fun deriveA256GcmKey(shared: ByteArray, apu: ByteArray, apv: ByteArray): ByteArray =
        deriveSelectiveA256GcmKey(shared, apu, apv)
}

internal fun decryptSelectiveJwe(
    compact: ByteArray,
    recipientPrivate: java.security.PrivateKey,
    expectedKid: String,
    expectedNonce: String,
): Map<String, Any> {
    val parts = compact.toString(Charsets.US_ASCII).split('.')
    require(parts.size == 5 && parts[1].isEmpty())
    val header = objectOf(unb64(parts[0]))
    require(header["alg"] == "ECDH-ES" && header["enc"] == "A256GCM")
    require(header["kid"] == expectedKid) { "JWE kid mismatch" }
    val apvBytes = unb64(header.getValue("apv") as String)
    require(apvBytes.contentEquals(expectedNonce.toByteArray(Charsets.UTF_8))) { "JWE apv nonce mismatch" }
    val iv = unb64(parts[2])
    require(iv.size == 12) { "JWE IV must be 96 bits" }
    val ciphertext = unb64(parts[3])
    val tag = unb64(parts[4])
    require(tag.size == 16) { "JWE tag must be 128 bits" }
    val epk = header.getValue("epk") as Map<*, *>
    val peer = ecPublicKeyFromJwk(epk)
    val shared = KeyAgreement.getInstance("ECDH").run {
        init(recipientPrivate)
        doPhase(peer, true)
        generateSecret()
    }
    val contentKey = deriveSelectiveA256GcmKey(shared, unb64(header.getValue("apu") as String), apvBytes)
    try {
        val plaintext = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(contentKey, "AES"), GCMParameterSpec(128, iv))
            updateAAD(parts[0].toByteArray(Charsets.US_ASCII))
            doFinal(ciphertext + tag)
        }
        return try {
            objectOf(plaintext)
        } finally {
            plaintext.fill(0)
        }
    } finally {
        shared.fill(0)
        contentKey.fill(0)
    }
}

internal fun verifyEhicSelectivePresentation(
    token: String,
    issuerPublicKey: java.security.PublicKey,
    expectedClaims: Set<String>,
    expectedNonce: String,
    expectedClientId: String,
    now: Long,
): Map<String, String> {
    val segments = token.split('~')
    require(segments.size >= 3)
    val issuerJwt = segments.first()
    val kbJwt = segments.last()
    val disclosures = segments.subList(1, segments.lastIndex)
    val issuerPayload = verifyJws(issuerJwt, issuerPublicKey, SD_JWT_TYPE)
    require(issuerPayload["iss"] == EHIC_AUTHORITY && issuerPayload["vct"] == EHIC_TYPE &&
        issuerPayload["_sd_alg"] == "sha-256")
    val iat = issuerPayload["iat"] as Long
    val exp = issuerPayload["exp"] as Long
    require(iat <= now && now < exp) { "EHIC credential outside validity window" }
    val allowedDigests = (issuerPayload["_sd"] as List<*>).filterIsInstance<String>().toSet()
    val disclosed = linkedMapOf<String, String>()
    for (encoded in disclosures) {
        require(b64(sha(encoded.toByteArray())) in allowedDigests)
        val array = SyntheticCorePrimitives.decode(unb64(encoded)) as List<*>
        require(array.size == 3)
        require(unb64(array[0] as String).size == 16) { "Invalid EHIC disclosure salt length" }
        val name = array[1] as String
        require(name !in disclosed) { "Duplicate EHIC disclosure claim" }
        disclosed[name] = array[2] as String
    }
    require(disclosures.size == disclosed.size && disclosed.keys == expectedClaims)
    val holderPublic = ecPublicKeyFromJwk((issuerPayload.getValue("cnf") as Map<*, *>)["jwk"] as Map<*, *>)
    val kbPayload = verifyJws(kbJwt, holderPublic, "kb+jwt")
    val kbIat = kbPayload["iat"] as Long
    require(kbIat in maxOf(iat, now - 300)..(now + 5)) { "Invalid kb+jwt iat" }
    val prefix = (listOf(issuerJwt) + disclosures).joinToString("~", postfix = "~")
    require(kbPayload["aud"] == expectedClientId && kbPayload["nonce"] == expectedNonce &&
        kbPayload["sd_hash"] == b64(sha(prefix.toByteArray())))
    return disclosed
}

internal fun deriveSelectiveA256GcmKey(shared: ByteArray, apu: ByteArray, apv: ByteArray): ByteArray {
    fun lengthPrefix(value: ByteArray) = ByteBuffer.allocate(4).putInt(value.size).array() + value
    return sha(
        byteArrayOf(0, 0, 0, 1) + shared + lengthPrefix("A256GCM".toByteArray()) +
            lengthPrefix(apu) + lengthPrefix(apv) + ByteBuffer.allocate(4).putInt(256).array(),
    )
}
