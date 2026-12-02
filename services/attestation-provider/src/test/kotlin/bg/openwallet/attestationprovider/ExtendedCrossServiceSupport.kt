package bg.openwallet.attestationprovider

import bg.openwallet.pidprovider.ATTESTATION_STATUS_RETENTION_SECONDS
import bg.openwallet.pidprovider.AttestationProfile
import bg.openwallet.pidprovider.AttestationSignerTrust
import bg.openwallet.pidprovider.AttestationStatusResolver
import bg.openwallet.pidprovider.CanonicalPidDecision
import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.pidprovider.CanonicalPidSource
import bg.openwallet.pidprovider.ExtendedCredentialScope
import bg.openwallet.pidprovider.MdocIssuer
import bg.openwallet.pidprovider.ParCommand
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.SdJwtIssuer
import bg.openwallet.pidprovider.SdJwtSignerMaterial
import bg.openwallet.pidprovider.TokenCommand
import bg.openwallet.pidprovider.TokenResult
import bg.openwallet.pidprovider.UnavailableWalletCleanupCounterpart
import bg.openwallet.pidprovider.VerifiedPoaConsentAuthority
import bg.openwallet.pidprovider.VerifiedUnitInvalidationAuthority
import bg.openwallet.pidprovider.VerifiedWalletCleanup
import bg.openwallet.pidprovider.syntheticCanonicalRecord
import bg.openwallet.validationservice.EhicIssuerTrust
import bg.openwallet.validationservice.EhicValidationRequest
import bg.openwallet.validationservice.ExtendedCredentialProfile
import bg.openwallet.validationservice.ExtendedCredentialTrust
import bg.openwallet.validationservice.ExtendedStatusTrust
import bg.openwallet.validationservice.FindingCode
import bg.openwallet.validationservice.MdlIssuerTrust
import bg.openwallet.validationservice.MdlValidationRequest
import bg.openwallet.validationservice.OpenId4VpSessionBinding
import bg.openwallet.validationservice.ValidationContext
import bg.openwallet.validationservice.ValidationObservation
import bg.openwallet.validationservice.ValidationOutcome
import bg.openwallet.validationservice.ValidationReport
import bg.openwallet.validationservice.ValidationService
import com.upokecenter.cbor.CBORObject
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Base64

/**
 * pid-provider's production authorization server ([PidIssuanceService]) with the B-C2 extended mDL / EHIC scopes
 * enabled. Extended access tokens are obtained exclusively through its PAR -> authorize -> token flow with a
 * certificate-backed WIA, WIA PoP and DPoP, so the token the attestation provider redeems is minted by
 * `PidIssuanceService.issueExtendedToken` itself rather than assembled by the test.
 */
internal class PidExtendedAuthorizationServer(
    private val runId: String,
    clock: Clock,
    teardown: Instant,
    accessTokenKey: KeyPair,
) {
    private val now = clock.instant()
    private val random = SecureRandom()
    private val walletPki = buildIssuerCertPair("E2E-Wallet", now)
    private val wiaStatusUri = CanonicalAttestationProfile.wiaStatusUriTemplate.replace("{run_id}", runId).replace("{list_id}", "list-1")
    private val profile = AttestationProfile(
        WALLET_VERSION, WALLET_CERTIFICATION_URI, CanonicalAttestationProfile.kaCertificationUri, wiaStatusUri,
        CanonicalAttestationProfile.kaStatusUriTemplate.replace("{run_id}", runId).replace("{list_id}", "list-1"),
        teardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS),
    )
    private val service: PidIssuanceService = run {
        val pidDs = buildIssuerCertPair("E2E-PID-DS", now)
        val pidSd = buildIssuerCertPair("E2E-PID-SD", now)
        val authority = generateEcP256()
        PidIssuanceService(
            activeRunId = runId,
            walletAuthority = walletPki.rootCert.publicKey,
            // pid-provider's own synthetic canonical source; the token `sub` is that record's source identifier.
            pidSource = CanonicalPidSource { issuanceId ->
                CanonicalPidDecision(syntheticCanonicalRecord(issuanceId, now.minusSeconds(60), now.minusSeconds(60),
                    now.plusSeconds(20L * 86_400)), null)
            },
            mdocIssuer = MdocIssuer(bg.openwallet.pidprovider.DocumentSignerMaterial(
                bg.openwallet.pidprovider.deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, pidDs.leafKey.public),
                now.minusSeconds(60), teardown, pidDs.leafKey, pidDs.leafCert.encoded, pidDs.rootCert.encoded, pidDs.crl.encoded,
            ), clock),
            sdJwtIssuer = SdJwtIssuer(SdJwtSignerMaterial(
                CanonicalPidProfile.sdJwtSignerLogicalKeyId,
                bg.openwallet.pidprovider.deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, pidSd.leafKey.public),
                pidSd.leafKey, listOf(pidSd.leafCert.encoded),
            )),
            receiptKey = generateEcP256(),
            clock = clock,
            attestationProfile = profile,
            poaGrantKey = generateEcP256(),
            poaTokenKey = accessTokenKey,
            walletCleanup = VerifiedWalletCleanup(authority.public, clock::instant, UnavailableWalletCleanupCounterpart),
            consentAuthority = VerifiedPoaConsentAuthority(authority.public, clock::instant),
            unitInvalidationAuthority = VerifiedUnitInvalidationAuthority(authority.public, clock::instant),
            attestationSignerTrust = AttestationSignerTrust(walletPki.rootCert, setOf(walletPki.leafCert.publicKey), setOf(generateEcP256().public)),
            attestationStatusResolver = AttestationStatusResolver { _, _, _, _ -> teardown },
            plannedTeardown = teardown,
            extendedScopes = ExtendedCredentialScope.entries.toSet(),
        )
    }

    /** Runs PAR (single extended scope), authorize and the token endpoint; the DPoP key is the one the wallet will use at SVC-ATTEST. */
    fun obtain(scope: ExtendedCredentialScope, issuanceId: String, dpopKey: KeyPair): TokenResult {
        val wiaKey = generateEcP256()
        val wia = wia(wiaKey)
        val verifier = B64.encodeToString(ByteArray(32).also(random::nextBytes))
        val par = service.par(ParCommand(
            runId, issuanceId, service.oauthEndpoint(runId, "par"), wia, wiaPop(wiaKey), PublicJwk.fromKey(dpopKey.public).thumbprint(),
            "", "", listOf(scope.wire), codeChallenge = sha256B64(verifier),
            stateValue = B64.encodeToString(ByteArray(32).also(random::nextBytes)),
        ))
        val authorized = service.authorize(runId, par.requestUri, CanonicalPidProfile.clientId, "")
        val tokenEndpoint = service.oauthEndpoint(runId, "token")
        val result = service.token(TokenCommand(runId, checkNotNull(authorized.authorizationCode), tokenEndpoint, wia, wiaPop(wiaKey),
            dpop(dpopKey, tokenEndpoint), verifier))
        check(result.scope == scope.wire && result.refreshToken.isEmpty()) { "pid-provider extended token response: $result" }
        return result
    }

    private fun wia(key: KeyPair): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaType)
            .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(walletPki.leafCert.encoded))),
        JSON.createObjectNode()
            .set("client_status", JSON.createObjectNode().put("exp", profile.statusExpiresAt.epochSecond)
                .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", profile.wiaStatusIndex).put("uri", wiaStatusUri))))
            .set("cnf", JSON.createObjectNode().set("jwk", PublicJwk.fromKey(key.public).node()))
            .put("exp", now.plusSeconds(900).epochSecond)
            .put("sub", CanonicalPidProfile.clientId)
            .put("wallet_link", CanonicalPidProfile.walletLink)
            .put("wallet_name", CanonicalPidProfile.walletName)
            .put("wallet_solution_certification_information", WALLET_CERTIFICATION_URI)
            .put("wallet_version", WALLET_VERSION),
        walletPki.leafKey,
    )

    private fun wiaPop(key: KeyPair): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaPopType),
        JSON.createObjectNode().put("aud", CanonicalPidProfile.authorizationServerIssuer).put("iat", now.epochSecond)
            .put("iss", CanonicalPidProfile.clientId).put("jti", B64.encodeToString(ByteArray(16).also(random::nextBytes))),
        key,
    )

    private fun dpop(key: KeyPair, endpoint: String): String = Jose.sign(
        JSON.createObjectNode().put("alg", CanonicalPidProfile.dpopAlgorithm).set("jwk", PublicJwk.fromKey(key.public).node())
            .put("typ", CanonicalPidProfile.dpopType),
        JSON.createObjectNode().put("htm", "POST").put("htu", endpoint).put("iat", now.epochSecond)
            .put("jti", B64.encodeToString(ByteArray(16).also(random::nextBytes))),
        key,
    )

    private companion object {
        const val WALLET_VERSION = "1.0.0"
        const val WALLET_CERTIFICATION_URI = "https://certification.bg-open-wallet.test/wallet-solution/v1"
    }
}

internal const val E2E_VERIFIER_CLIENT_ID = "x509_san_dns:verifier.bg-open-wallet.test"
internal const val E2E_VERIFIER_RESPONSE_URI = "https://verifier.bg-open-wallet.test/oid4vp/response"

// validation-service's admitted extended presentation policies (`ValidationService.MDL_POLICY_ID` / `EHIC_POLICY_ID`).
private const val VALIDATION_MDL_POLICY_ID = "mdl-presentation-policy-v1"
private const val VALIDATION_EHIC_POLICY_ID = "ehic-presentation-policy-v1"

/**
 * Wallet-side ISO/IEC 18013-5 DeviceResponse for one issued mDL: the issuer-signed structure exactly as SVC-ATTEST
 * returned it, plus a detached ES256 DeviceAuth by the holder device key over the OpenID4VP 1.0 (Annex B.2.6.1)
 * SessionTranscript `[null, null, ["OpenID4VPHandover", SHA-256([client_id, nonce, null, response_uri])]]`.
 */
internal fun walletMdlDeviceResponse(issuerSigned: ByteArray, device: KeyPair, nonce: String): ByteArray {
    val signed = CBORObject.DecodeFromBytes(issuerSigned)
    val issuerAuth = signed["issuerAuth"].let { if (it.HasMostOuterTag(18)) it.UntagOne() else it }
    val docType = CBORObject.DecodeFromBytes(CBORObject.DecodeFromBytes(issuerAuth[2].GetByteString()).GetByteString())["docType"].AsString()
    val deviceNameSpaces = CBORObject.FromObjectAndTag(CBORObject.NewMap().EncodeToBytes(), 24)
    val handoverInfo = CBORObject.NewArray().Add(E2E_VERIFIER_CLIENT_ID).Add(nonce).Add(CBORObject.Null).Add(E2E_VERIFIER_RESPONSE_URI)
    val transcript = CBORObject.NewArray().Add(CBORObject.Null).Add(CBORObject.Null)
        .Add(CBORObject.NewArray().Add("OpenID4VPHandover").Add(CBORObject.FromObject(sha256(handoverInfo.EncodeToBytes()))))
    val deviceAuthentication = CBORObject.NewArray().Add("DeviceAuthentication").Add(transcript).Add(docType).Add(deviceNameSpaces)
    val deviceAuthenticationBytes = CBORObject.FromObjectAndTag(deviceAuthentication.EncodeToBytes(), 24).EncodeToBytes()
    val protectedBytes = CBORObject.NewMap().Add(1, -7).EncodeToBytes()
    val toBeSigned = CBORObject.NewArray().Add("Signature1").Add(CBORObject.FromObject(protectedBytes))
        .Add(CBORObject.FromObject(ByteArray(0))).Add(CBORObject.FromObject(deviceAuthenticationBytes)).EncodeToBytes()
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(device.private)
        update(toBeSigned)
        sign()
    }
    val deviceSignature = CBORObject.NewArray().Add(CBORObject.FromObject(protectedBytes)).Add(CBORObject.NewMap())
        .Add(CBORObject.Null).Add(CBORObject.FromObject(signature))
    val document = CBORObject.NewMap()
        .Add("docType", docType)
        .Add("issuerSigned", signed)
        .Add("deviceSigned", CBORObject.NewMap().Add("nameSpaces", deviceNameSpaces)
            .Add("deviceAuth", CBORObject.NewMap().Add("deviceSignature", deviceSignature)))
    return CBORObject.NewMap().Add("version", "1.0").Add("documents", CBORObject.NewArray().Add(document)).Add("status", 0)
        .EncodeToBytes()
}

/** Wallet-side EHIC SD-JWT VC presentation: `issuer-jwt~disclosures~` as issued plus a KB-JWT `{aud, iat, nonce, sd_hash}`. */
internal fun walletEhicPresentation(credential: String, holder: KeyPair, nonce: String, now: Instant): ByteArray {
    check(credential.endsWith("~"))
    val kb = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "kb+jwt"),
        JSON.createObjectNode().put("aud", E2E_VERIFIER_CLIENT_ID).put("iat", now.epochSecond).put("nonce", nonce)
            .put("sd_hash", sha256B64(credential)),
        holder,
    )
    return (credential + kb).toByteArray(StandardCharsets.US_ASCII)
}

/**
 * validation-service configured with server-pinned trust built only from the deployment's certificates: the mDL IACA,
 * the EHIC issuer root (plus its signer SPKI pin) and, per credential type, the status-list root, issuer identifier,
 * logical status signer and status URI prefix of SVC-ATTEST's `/status/{run}/extended/{type}/` lists.
 */
internal fun extendedValidationService(
    issuerIdentifier: String,
    runId: String,
    mdlIaca: X509Certificate,
    ehicRoot: X509Certificate,
    ehicSigner: X509Certificate,
    mdlStatusRoot: X509Certificate,
    ehicStatusRoot: X509Certificate,
): ValidationService {
    fun status(kind: ExtendedCredentialKind, root: X509Certificate) = ExtendedStatusTrust(
        root.encoded, issuerIdentifier, "$EXTENDED_STATUS_LOGICAL_KEY_PREFIX-${kind.name}",
        "$issuerIdentifier/status/$runId/extended/${kind.statusType}/", 1,
    )
    return ValidationService(ExtendedCredentialTrust(
        MdlIssuerTrust(mdlIaca.encoded, status(ExtendedCredentialKind.MDL, mdlStatusRoot)),
        EhicIssuerTrust(ehicRoot.encoded, issuerIdentifier, status(ExtendedCredentialKind.EHIC, ehicStatusRoot),
            listOf(ehicSigner.publicKey.encoded)),
    ))
}

internal fun mdlValidationRequest(deviceResponse: ByteArray, statusListJwt: ByteArray, nonce: String, dsCrl: ByteArray, now: Instant) =
    MdlValidationRequest(
        ValidationContext("mso_mdoc", CanonicalAttestationProfile.rootProfileId, "1", VALIDATION_MDL_POLICY_ID, "1", now),
        deviceResponse, statusListJwt, OpenId4VpSessionBinding(E2E_VERIFIER_CLIENT_ID, nonce, E2E_VERIFIER_RESPONSE_URI),
        ExtendedCredentialProfile.MDL_ELEMENTS.toSet(), now, dsCrl,
    )

internal fun ehicValidationRequest(presentation: ByteArray, statusListJwt: ByteArray, nonce: String, now: Instant) =
    EhicValidationRequest(
        ValidationContext(ExtendedCredentialProfile.EHIC_TYP, CanonicalAttestationProfile.rootProfileId, "1",
            VALIDATION_EHIC_POLICY_ID, "1", now),
        presentation, statusListJwt, E2E_VERIFIER_CLIENT_ID, nonce, ExtendedCredentialProfile.EHIC_CLAIMS.toSet(), now,
    )

internal fun ValidationReport.requireValid(label: String) = check(result == ValidationOutcome.VALID &&
    findings.isNotEmpty() && findings.all { it.code == FindingCode.VALIDATED }) { "$label must validate: $result $findings" }

internal fun ValidationReport.requireRevoked(label: String) = check(result == ValidationOutcome.INVALID &&
    findings.any { it.code == FindingCode.REVOKED && it.observation == ValidationObservation.REVOKED }) {
    "$label must be reported REVOKED: $result $findings"
}

internal fun fixtureExtendedWiaStatus(run: String, expiresAt: Instant): StatusLifecycleCounterpart =
    object : StatusLifecycleCounterpart by UnavailableStatusLifecycle {
        override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus {
            check(runId == run && wiaDigest.matches(Regex("[0-9a-f]{64}")))
            return UpstreamStatus(CanonicalAttestationProfile.wiaStatusUriTemplate
                .replace("{run_id}", runId).replace("{list_id}", "list-1"), 7, expiresAt)
        }
    }
