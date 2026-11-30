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
internal const val BROWSER_ORIGIN = "https://browser-handoff.bg-open-wallet.test"
internal const val INTERMEDIARY_PURPOSE = "route_identity_request"
internal val BROWSER_INTERMEDIARY = HistoryIntermediary(
    "synthetic-browser-intermediary", "Synthetic Civic Intermediary", BROWSER_ORIGIN,
)
internal const val RP_LAWFUL_BASIS = "NOT_APPLICABLE_SYNTHETIC"
internal const val REPORT_AUTHORITY = "Synthetic Bulgarian Data Protection Authority"
internal val REPORT_SUPERVISOR = SupervisingAuthority(REPORT_AUTHORITY, "BG", "https://rights.bg-open-wallet.test")

/** In-process relying party. Core pins the wire authority; the registered display authority is separate. */
internal class DemoPresentation(private val pid: StoredCredential.Pid, private val now: () -> Long) {
    private val partyKey = p256()
    private val registryKey = p256()
    private val responseKey = p256()
    private val chain = SyntheticCorePrimitives.certificate(partyKey.public, reader = true)
    private val client = OnlinePresentationClient()
    val requestReference = reference()
    private val nonce = reference(32)
    private val state = reference(32)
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
            prefix, PID_CLAIMS, aki, digest(chain.leafDer), digest(partyKey.public.encoded),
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
                "alg" to "ECDH-ES", "kid" to reference(), "use" to "enc",
            ))),
            "vp_formats_supported" to mapOf("dc+sd-jwt" to mapOf(
                "kb-jwt_alg_values" to listOf("ES256"), "sd-jwt_alg_values" to listOf("ES256"),
            )),
        )
        val dcql = mapOf("credentials" to listOf(mapOf(
            "id" to "pid", "format" to "dc+sd-jwt", "meta" to mapOf("vct_values" to listOf(PID_TYPE)),
            "claims" to PID_CLAIMS.sorted().map { mapOf("id" to it, "path" to listOf(it)) },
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

    fun submit(id: String, chosen: Set<String>): Pair<DisclosureResult, LocalHistoryRecord> {
        val request = requireNotNull(validated)
        val at = now()
        require(id == requestReference && DisclosureSelection(request.requestedClaims).allows(chosen))
        if (at >= request.expiresAt || at >= pid.project().validUntil) throw DisclosureExpired()
        val digest = requireNotNull(policyDigest)
        val authorization = DisclosureAuthorization(reference(), digest, chosen, at, at + 60, true)
        val minimized = client.authorize(LocalDisclosureCache(pid.receipt, digest, pid.project().claims), request.requestedClaims,
            PID_CLAIMS, authorization, at)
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

    fun deny(id: String): LocalHistoryRecord {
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
            PID_CLAIMS.sorted(), emptyList(), DisclosureIssue.INTERMEDIARY_UNVERIFIED.name,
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
            lengthPrefix(unb64(header.getValue("apu") as String)) + lengthPrefix(unb64(header.getValue("apv") as String)) +
            ByteBuffer.allocate(4).putInt(256).array())
        try {
            val plaintext = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(contentKey, "AES"), GCMParameterSpec(128, unb64(parts[2])))
                updateAAD(parts[0].toByteArray())
                doFinal(unb64(parts[3]) + unb64(parts[4]))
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
