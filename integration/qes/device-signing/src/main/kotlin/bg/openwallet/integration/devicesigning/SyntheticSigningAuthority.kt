package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.AssuranceClaim
import bg.openwallet.androidwallet.KeyAuthorization
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.SecureKeyAdapter
import bg.openwallet.androidwallet.SyntheticCertificateChain
import bg.openwallet.androidwallet.SyntheticSigningChallenge
import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.WorkloadSvid
import bg.openwallet.trustpublication.TrustProjectionService
import bg.openwallet.trustpublication.VerifiedBootstrap
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.X509CRLHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ArrayNode
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date

/** Digests taken from the verified bootstrap root row and the signed projection for this run. */
@ConsistentCopyVisibility
data class DeviceSigningRootBinding internal constructor(
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
    val bootstrapRootSha256: String,
    val projectionRootSha256: String,
) {
    companion object {
        fun fromVerifiedRun(bootstrap: VerifiedBootstrap, projections: TrustProjectionService): DeviceSigningRootBinding {
            val json = ObjectMapper()
            val context = bootstrap.context
            val head = projections.current()
            val decision = json.readTree(requireNotNull(head.decisionPayload).bytes())
            require(decision["run_id"].asString() == context.runId &&
                decision["profile_id"].asString() == context.profileId &&
                decision["bootstrap_digest"].asString() == bootstrap.compactDigest) { "SIGNING_CA_TEST_ROOT_ESCAPE" }
            val bootstrapRoots = json.readTree(bootstrap.trustRoots.bytes()) as ArrayNode
            val projectedRoots = decision["trust_domains"] as ArrayNode

            fun digest(roots: ArrayNode): String {
                val root = roots.single { it["trust_domain_id"].asString() == "SYNTHETIC_DEVICE_SIGNING" }
                require(root["root_logical_key_id"].asString() == "device-signing-ca") { "SIGNING_CA_TEST_ROOT_ESCAPE" }
                return root["root_der_sha256"].asString()
            }

            return DeviceSigningRootBinding(context.runId, context.runStart, context.teardown, digest(bootstrapRoots), digest(projectedRoots))
        }
    }
}

interface DeviceSigningBrokerHandle {
    fun publicKeySpki(): ByteArray
    fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray
}

/** The authenticated client and its PKG-TESTKIT SVID are supplied by the runtime composition. */
class OpsKeysDeviceSigningHandle(
    private val broker: OpaqueKeyOperations,
    private val svid: WorkloadSvid,
    brokerPublicSpki: ByteArray,
) : DeviceSigningBrokerHandle {
    private val spki = brokerPublicSpki.clone()

    override fun publicKeySpki(): ByteArray = spki.clone()

    override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray =
        broker.sign(svid, "device-signing-ca", "SYNTHETIC_NON_QUALIFIED_DEVICE_CERTIFICATE_ISSUANCE",
            "device-signing", tbsDer).also {
            check(it.publicKeySpki.contentEquals(spki)) { "SIGNING_CA_TEST_ROOT_ESCAPE" }
        }.signature
}

internal data class IssuedSyntheticLeaf(
    val chain: SyntheticCertificateChain,
    val serial: BigInteger,
    val bindingDigest: String,
    val revocationHandle: String,
)

class SyntheticSigningAuthority(
    binding: DeviceSigningRootBinding,
    rootDer: ByteArray,
    private val broker: DeviceSigningBrokerHandle,
    private val earlyRenewalAt: Instant? = null,
    private val statePath: Path? = null,
    restoreClock: Clock = Clock.systemUTC(),
    private val maxEnrolments: Int = 2_048,
    private val maxIssuanceSnapshotBytes: Int = DeviceSigningState.maxIssuanceSize - DeviceSigningState.digestSize,
) {
    private data class Challenge(val requestId: String, val csrDigest: String, val value: SyntheticSigningChallenge)
    private data class Replay(val requestId: String, val binding: String, val issued: IssuedSyntheticLeaf, val expiresAt: Instant)
    private data class Enrolment(val serial: BigInteger, val notAfter: Instant, val spkiDigest: String)
    private data class Revocation(val serial: BigInteger, val at: Instant)

    val runId = binding.runId
    private val runStart = binding.runStart
    private val teardown = binding.teardown
    private val rootName = X500Name("CN=synthetic-signing-ca-v1")
    private val algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
    private val random = SecureRandom()
    val rootCertificate = verifyRoot(binding, rootDer.clone())
    private val challenges = mutableMapOf<String, Challenge>()
    private val challengeByRequest = mutableMapOf<String, String>()
    private val byChallenge = mutableMapOf<String, Replay>()
    private val byRequest = mutableMapOf<String, Replay>()
    private val enrolments = mutableMapOf<String, Enrolment>()
    private val serials = mutableSetOf<BigInteger>()
    private val revoked = mutableMapOf<BigInteger, Revocation>()
    private var renewalIssued = false
    private var publishedCrl: ByteArray? = null
    private var crlIssuedAt: Instant? = null
    private var crlNumber = 0L
    private var stateAvailable = true

    init {
        statePath?.let(DeviceSigningState::read)?.let { restored ->
            fun text(field: String) = DeviceSigningState.text(restored[field])
            require(text("run") == runId && decodeB64Url(text("root"), "root").contentEquals(rootCertificate.encoded))
            val entries = restored["enrolments"]
            require(entries.isObject && restored["renewalIssued"].isBoolean)
            for (handle in entries.propertyNames()) {
                val entry = entries[handle]
                require(decodeB64Url(handle, "revocation handle").size == 32 && entry.isObject &&
                    entry.propertyNames().toSet() == setOf("serial", "notAfter", "spkiDigest"))
                val serial = BigInteger(DeviceSigningState.text(entry["serial"]), 16)
                val notAfter = Instant.parse(DeviceSigningState.text(entry["notAfter"]))
                val spkiDigest = DeviceSigningState.text(entry["spkiDigest"])
                require(serial.signum() == 1 && serial.bitLength() <= 159 && serials.add(serial) &&
                    notAfter > runStart && notAfter <= teardown && spkiDigest.matches(HEX_DIGEST))
                enrolments[handle] = Enrolment(serial, notAfter, spkiDigest)
            }
            renewalIssued = restored["renewalIssued"].asBoolean()
            require(!renewalIssued || enrolments.size >= 2)
            if (!restored["crl"].isNull) restoreCrl(decodeB64Url(text("crl"), "CRL"))
            restored["replays"]?.let { replays ->
                restoreReplays(replays, restoreClock.instant())
                if (byRequest.size < replays.size()) persist(enrolments, renewalIssued, publishedCrl)
            }
        }
    }

    private fun restoreReplays(entries: JsonNode, now: Instant) {
        require(entries.isObject)
        val factory = CertificateFactory.getInstance("X.509")
        for (challenge in entries.propertyNames()) {
            val entry = entries[challenge]
            fun field(name: String) = DeviceSigningState.text(entry[name])
            require(decodeB64Url(challenge, "challenge").size == 32 && entry.isObject &&
                entry.propertyNames().toSet() == setOf("requestId", "binding", "expiresAt", "leaf", "handle"))
            val expiresAt = Instant.parse(field("expiresAt"))
            val challengedAt = expiresAt.minus(Duration.ofHours(24))
            require(challengedAt.epochSecond >= runStart.epochSecond && challengedAt < teardown)
            if (expiresAt <= now || now >= teardown) continue
            val requestId = field("requestId")
            val binding = field("binding")
            val handle = field("handle")
            val enrolment = enrolments.getValue(handle)
            val der = decodeB64Url(field("leaf"), "leaf")
            val leaf = factory.generateCertificate(der.inputStream()) as X509Certificate
            leaf.verify(rootCertificate.publicKey)
            require(isRequestId(requestId) && binding.matches(HEX_DIGEST) && der.contentEquals(leaf.encoded) &&
                leaf.issuerX500Principal == rootCertificate.subjectX500Principal && leaf.serialNumber == enrolment.serial &&
                leaf.notBefore.toInstant() in challengedAt..<challengedAt.plusSeconds(300) &&
                leaf.notAfter.toInstant() == enrolment.notAfter && sha256Hex(leaf.publicKey.encoded) == enrolment.spkiDigest)
            val issued = IssuedSyntheticLeaf(SyntheticCertificateChain(der, rootCertificate.encoded), enrolment.serial, binding, handle)
            val replay = Replay(requestId, binding, issued, expiresAt)
            require(byRequest.putIfAbsent(requestId, replay) == null)
            byChallenge[challenge] = replay
        }
    }

    private fun restoreCrl(encoded: ByteArray) {
        val crl = CertificateFactory.getInstance("X.509").generateCRL(encoded.inputStream()) as X509CRL
        val holder = X509CRLHolder(encoded)
        crl.verify(rootCertificate.publicKey)
        val issuedAt = crl.thisUpdate.toInstant()
        val number = ASN1Integer.getInstance(holder.getExtension(Extension.cRLNumber).parsedValue).longValueExact()
        require(crl.encoded.contentEquals(encoded) && crl.version == 2 && crl.issuerX500Principal == rootCertificate.subjectX500Principal &&
            crl.sigAlgOID == algorithm.algorithm.id && issuedAt >= runStart && issuedAt < teardown &&
            crl.nextUpdate.toInstant() == issuedAt.plusSeconds(3600) && number > 0)
        for (entry in crl.revokedCertificates.orEmpty()) {
            val serial = entry.serialNumber
            val at = entry.revocationDate.toInstant()
            require(serial in serials && at in runStart..issuedAt && revoked.put(serial, Revocation(serial, at)) == null)
        }
        publishedCrl = encoded
        crlIssuedAt = issuedAt
        crlNumber = number
    }

    private fun persist(
        entries: Map<String, Enrolment>,
        renewed: Boolean,
        crl: ByteArray?,
        replays: Map<String, Replay> = byChallenge,
        isIssuance: Boolean = false,
    ) {
        if (isIssuance && entries.size > maxEnrolments) {
            throw IllegalArgumentException("SIGNING_CA_CAPACITY_EXCEEDED")
        }
        val path = statePath ?: return
        val limit = if (isIssuance) maxIssuanceSnapshotBytes else DeviceSigningState.maxSize - DeviceSigningState.digestSize
        try {
            DeviceSigningState.replace(path, mapOf(
                "version" to 2, "run" to runId, "root" to b64Url(rootCertificate.encoded),
                "enrolments" to entries.mapValues { (_, entry) ->
                    mapOf("serial" to entry.serial.toString(16), "notAfter" to entry.notAfter.toString(),
                        "spkiDigest" to entry.spkiDigest)
                },
                "renewalIssued" to renewed, "crl" to crl?.let(::b64Url),
                "replays" to replays.mapValues { (_, replay) ->
                    mapOf("requestId" to replay.requestId, "binding" to replay.binding, "expiresAt" to replay.expiresAt.toString(),
                        "leaf" to b64Url(replay.issued.chain.leafDer), "handle" to replay.issued.revocationHandle)
                },
            ), maxPayloadBytes = limit)
        } catch (_: DeviceSigningCapacityExceeded) {
            // Snapshot capacity was checked before touching disk; preserve last valid state.
            throw IllegalArgumentException("SIGNING_CA_CAPACITY_EXCEEDED")
        } catch (failure: Exception) {
            // An I/O error may follow the durable replacement. Resume only from disk.
            stateAvailable = false
            throw IllegalStateException("SIGNING_CA_STATUS_STALE", failure)
        }
    }

    @Synchronized internal fun challenge(requestId: String, csrDigest: String, now: Instant): SyntheticSigningChallenge {
        require(isRequestId(requestId) && csrDigest.matches(HEX_DIGEST)) { "CHALLENGE_BINDING_REJECTED" }
        requireRunOpen(now)
        purge(now)
        challengeByRequest[requestId]?.let { existing ->
            val stored = challenges.getValue(existing)
            require(stored.csrDigest == csrDigest) { "CHALLENGE_REPLAY_CONFLICT_REJECTED" }
            return stored.value
        }
        require(requestId !in byRequest) { "CHALLENGE_REPLAY_CONFLICT_REJECTED" }
        val token = generateSequence(::randomToken).first { it !in challenges && it !in byChallenge }
        val value = SyntheticSigningChallenge(token, now.epochSecond, now.plusSeconds(300).epochSecond)
        challenges[value.value] = Challenge(requestId, csrDigest, value)
        challengeByRequest[requestId] = value.value
        return value
    }

    @Synchronized internal fun issue(
        csrDer: ByteArray,
        compactProof: ByteArray,
        challenge: SyntheticSigningChallenge,
        requestId: String,
        trustedNow: Instant,
    ): IssuedSyntheticLeaf = issue(csrDer, compactProof, challenge.value, requestId, trustedNow)

    @Synchronized internal fun issue(
        csrDer: ByteArray,
        compactProof: ByteArray,
        challenge: String,
        requestId: String,
        now: Instant,
        predecessorHandle: String? = null,
        targetSpkiDigest: String? = null,
    ): IssuedSyntheticLeaf {
        requireRunOpen(now)
        require(isRequestId(requestId)) { "CHALLENGE_BINDING_REJECTED" }
        purge(now)
        val csrDigest = sha256Hex(csrDer)
        val proofBinding = sha256Hex(jcsObject(
            "certificate_challenge" to jcsString(challenge), "csr_sha256" to jcsString(csrDigest),
            "profile_id" to jcsString(DeviceSigningCanon.SIGNING_PROFILE_ID), "request_id" to jcsString(requestId),
            "run_id" to jcsString(runId), "predecessor" to jcsString(predecessorHandle.orEmpty()),
        ))
        val replay = byChallenge[challenge] ?: byRequest[requestId]
        if (replay != null) require(replay.binding == proofBinding) { "CHALLENGE_REPLAY_CONFLICT_REJECTED" }
        else {
            val stored = challenges[challenge] ?: throw IllegalArgumentException("CHALLENGE_STALE_REJECTED")
            require(now.epochSecond in stored.value.issuedAt until stored.value.expiresAt) { "CHALLENGE_STALE_REJECTED" }
            require(stored.requestId == requestId && stored.csrDigest == csrDigest) { "CHALLENGE_BINDING_REJECTED" }
        }
        val publicKey = validateCsr(csrDer)
        val spkiDigest = sha256Hex(publicKey.encoded)
        require(targetSpkiDigest == null || targetSpkiDigest == spkiDigest) { "CERTIFICATE_SPKI_REJECTED" }
        verifyProof(compactProof, publicKey, csrDigest, challenge, requestId)
        if (replay != null) return replay.issued.copyChain()

        if (predecessorHandle != null) {
            val predecessor = enrolments[predecessorHandle] ?: throw IllegalArgumentException("CERTIFICATE_REVOCATION_HANDLE_REJECTED")
            val scheduled = predecessor.notAfter <= now.plus(Duration.ofDays(7)) && predecessor.notAfter < teardown
            require(!renewalIssued && predecessor.serial !in revoked && predecessor.spkiDigest != spkiDigest &&
                now < predecessor.notAfter && (scheduled || now == earlyRenewalAt)
            ) { "CERTIFICATE_RENEWAL_REJECTED" }
        }
        val serial = generateSequence(::randomSerial).first { it !in serials }
        val leaf = leafCertificate(publicKey, serial, now.truncatedTo(ChronoUnit.SECONDS))
        check(leaf.publicKey.encoded.contentEquals(publicKey.encoded)) { "CERTIFICATE_SPKI_REJECTED" }
        val handle = generateSequence(::randomToken).first { it !in enrolments }
        val issued = IssuedSyntheticLeaf(SyntheticCertificateChain(leaf.encoded, rootCertificate.encoded), serial, proofBinding, handle)
        val enrolment = Enrolment(serial, leaf.notAfter.toInstant(), spkiDigest)
        val renewed = renewalIssued || predecessorHandle != null
        val challengedAt = Instant.ofEpochSecond(challenges.getValue(challenge).value.issuedAt)
        val entry = Replay(requestId, proofBinding, issued, challengedAt.plus(Duration.ofHours(24)))
        persist(enrolments + (handle to enrolment), renewed, publishedCrl, byChallenge + (challenge to entry), isIssuance = true)
        serials += serial
        enrolments[handle] = enrolment
        renewalIssued = renewed
        byChallenge[challenge] = entry
        byRequest[requestId] = entry
        return issued.copyChain()
    }

    @Synchronized internal fun revoke(handle: String, now: Instant) {
        requireRunOpen(now)
        val serial = enrolments[handle]?.serial ?: throw IllegalArgumentException("CERTIFICATE_REVOCATION_HANDLE_REJECTED")
        publishCrl(now, listOf(serial))
    }

    @Synchronized internal fun crl(now: Instant): ByteArray = publishCrl(now, emptySet())

    /** The rotation journal replays committed serials here. Publication can only add revocations. */
    @Synchronized internal fun publishCrl(now: Instant, revokedSerials: Collection<BigInteger>): ByteArray {
        requireStateAvailable()
        purge(now)
        require(revokedSerials.all { it in serials }) { "CERTIFICATE_REVOCATION_HANDLE_REJECTED" }
        val freshAt = crlIssuedAt
        val newSerials = revokedSerials.toSet() - revoked.keys
        if (freshAt != null && newSerials.isEmpty() && now >= freshAt &&
            (now < freshAt.plusSeconds(900) || now >= teardown && now < freshAt.plusSeconds(3600))) {
            return requireNotNull(publishedCrl).clone()
        }
        require(now >= runStart && now < teardown) { "CRL_TIME_REJECTED" }
        require(freshAt == null || now >= freshAt) { "CRL_TIME_REJECTED" }
        val issuedAt = now.truncatedTo(ChronoUnit.SECONDS)
        val nextNumber = Math.incrementExact(crlNumber)
        val builder = X509v2CRLBuilder(rootName, Date.from(issuedAt))
            .setNextUpdate(Date.from(issuedAt.plusSeconds(3600)))
            .addExtension(Extension.cRLNumber, false, ASN1Integer(nextNumber))
        val additions = newSerials.associateWith { Revocation(it, issuedAt) }
        (revoked + additions).toSortedMap().values.forEach {
            builder.addCRLEntry(it.serial, Date.from(it.at), CRLReason.unspecified)
        }
        val encoded = builder.build(brokerSigner()).encoded
        persist(enrolments, renewalIssued, encoded)
        revoked.putAll(additions)
        publishedCrl = encoded
        crlIssuedAt = issuedAt
        crlNumber = nextNumber
        return encoded.clone()
    }

    private fun verifyRoot(binding: DeviceSigningRootBinding, rootDer: ByteArray): X509Certificate =
        validated("SIGNING_CA_TEST_ROOT_ESCAPE") {
            val root = CertificateFactory.getInstance("X.509").generateCertificate(rootDer.inputStream()) as X509Certificate
            require(decodeB64Url(runId, "run id").size == 16 && runStart < teardown && runStart.nano == 0 && teardown.nano == 0)
            require(earlyRenewalAt == null || earlyRenewalAt > runStart && earlyRenewalAt < teardown)
            val digest = sha256Hex(rootDer)
            require(root.encoded.contentEquals(rootDer) && digest == binding.bootstrapRootSha256 && digest == binding.projectionRootSha256)
            require(root.version == 3 && root.subjectX500Principal.encoded.contentEquals(rootName.encoded) &&
                root.issuerX500Principal == root.subjectX500Principal && root.basicConstraints == 0 &&
                root.criticalExtensionOIDs.containsAll(setOf(Extension.basicConstraints.id, Extension.keyUsage.id)) &&
                root.keyUsage?.withIndex()?.filter { it.value }?.map { it.index } == listOf(5, 6) &&
                root.notBefore.toInstant() == runStart && root.notAfter.toInstant() == teardown.plus(Duration.ofDays(31)) &&
                root.sigAlgOID == algorithm.algorithm.id && root.getExtensionValue("1.3.6.1.5.5.7.1.3") == null)
            val key = p256PublicKey(root.publicKey.encoded)
            require(key.encoded.contentEquals(broker.publicKeySpki()))
            root.verify(key)
            root
        }

    private fun validateCsr(csrDer: ByteArray): PublicKey {
        val csr = validated("CSR_DER_REJECTED") {
            require(csrDer.size in 1..8192)
            PKCS10CertificationRequest(csrDer).also {
                require(it.toASN1Structure().getEncoded(ASN1Encoding.DER).contentEquals(csrDer))
            }
        }
        require(csr.subject.rdNs.isEmpty() && csr.attributes.isEmpty()) { "CSR_IDENTITY_REJECTED" }
        val publicKey = validated("CSR_KEY_NOT_P256") { p256PublicKey(csr.subjectPublicKeyInfo.encoded) }
        validated("CSR_POP_REJECTED") {
            require(csr.signatureAlgorithm == algorithm &&
                csr.isSignatureValid(JcaContentVerifierProviderBuilder().build(publicKey)))
        }
        return publicKey
    }

    private fun verifyProof(proof: ByteArray, publicKey: PublicKey, csrDigest: String, challenge: String, requestId: String) {
        require(proof.size in 1..8192) { "CHALLENGE_PROOF_COMPACT_REJECTED" }
        val parts = proof.toString(StandardCharsets.US_ASCII).split('.')
        require(parts.size == 3) { "CHALLENGE_PROOF_COMPACT_REJECTED" }
        val header = validated("CHALLENGE_HEADER_REJECTED") { decodeB64Url(parts[0], "header").toString(Charsets.UTF_8) }
        val payload = validated("CHALLENGE_BINDING_REJECTED") { decodeB64Url(parts[1], "payload").toString(Charsets.UTF_8) }
        requireExactFields(header, mapOf(
            "alg" to "ES256", "kid" to b64Url(sha256(publicKey.encoded)),
            "typ" to "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws",
        ), "CHALLENGE_HEADER_REJECTED")
        requireExactFields(payload, mapOf(
            "certificate_challenge" to challenge, "csr_sha256" to csrDigest,
            "domain" to "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1", "profile_id" to DeviceSigningCanon.SIGNING_PROFILE_ID,
            "request_id" to requestId, "run_id" to runId,
        ), "CHALLENGE_BINDING_REJECTED")
        val signature = validated("CHALLENGE_SIGNATURE_REJECTED") { decodeB64Url(parts[2], "signature") }
        require(signature.size == 64 && isLowS(signature)) { "CHALLENGE_SIGNATURE_NOT_LOW_S" }
        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
        require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey)
            update(signingInput)
            verify(signature)
        }) { "CHALLENGE_SIGNATURE_REJECTED" }
    }

    private fun leafCertificate(publicKey: PublicKey, serial: BigInteger, now: Instant): X509Certificate {
        val extensions = JcaX509ExtensionUtils()
        val distributionPoint = GeneralName(GeneralName.uniformResourceIdentifier,
            "https://trust.bg-open-wallet.test/device-signing/$runId/crl.crl")
        val notAfter = minOf(now.plus(Duration.ofDays(30)), teardown, rootCertificate.notAfter.toInstant())
        val builder = JcaX509v3CertificateBuilder(rootName, serial, Date.from(now), Date.from(notAfter),
            X500Name("CN=Synthetic Test Signer No Identity"), publicKey)
            .addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            .addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(publicKey))
            .addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(rootCertificate))
            .addExtension(Extension.cRLDistributionPoints, false, CRLDistPoint(arrayOf(
                DistributionPoint(DistributionPointName(GeneralNames(distributionPoint)), null, null),
            )))
        return JcaX509CertificateConverter().getCertificate(builder.build(brokerSigner()))
    }

    private fun brokerSigner(): ContentSigner = object : ContentSigner {
        private val bytes = ByteArrayOutputStream()
        override fun getAlgorithmIdentifier(): AlgorithmIdentifier = algorithm
        override fun getOutputStream() = bytes
        override fun getSignature(): ByteArray {
            val tbs = bytes.toByteArray()
            val signature = broker.signCertificateOrCrl(tbs.clone())
            check(Signature.getInstance("SHA256withECDSA").run {
                initVerify(rootCertificate.publicKey)
                update(tbs)
                verify(signature)
            }) { "SIGNING_CA_TEST_ROOT_ESCAPE" }
            return signature
        }
    }

    private fun purge(now: Instant) {
        challenges.values.removeIf { stored ->
            val stale = now.epochSecond >= stored.value.expiresAt
            if (stale) challengeByRequest.remove(stored.requestId)
            stale
        }
        byChallenge.values.removeIf { replay ->
            val stale = now >= replay.expiresAt
            if (stale) byRequest.remove(replay.requestId)
            stale
        }
    }

    private fun requireRunOpen(now: Instant) {
        requireStateAvailable()
        require(now >= runStart && now < teardown) { "SIGNING_CA_RUN_WINDOW_REJECTED" }
    }

    private fun requireStateAvailable() {
        check(stateAvailable) { "SIGNING_CA_STATUS_STALE" }
    }

    private fun isRequestId(value: String) =
        value.length == 22 && runCatching { decodeB64Url(value, "request id").size == 16 }.getOrDefault(false)

    private fun randomToken() = b64Url(ByteArray(32).also(random::nextBytes))
    private fun randomSerial(): BigInteger = BigInteger(1, ByteArray(16).also(random::nextBytes)
        .also { it[0] = (it[0].toInt() or 0x80).toByte() })

    private fun IssuedSyntheticLeaf.copyChain() = copy(chain = SyntheticCertificateChain(chain.leafDer.clone(), chain.rootDer.clone()))

    private fun isLowS(signature: ByteArray): Boolean {
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        return r.signum() > 0 && r < P256.order && s.signum() > 0 && s <= P256.order.shiftRight(1)
    }

    private fun p256PublicKey(spki: ByteArray): PublicKey {
        val info = SubjectPublicKeyInfo.getInstance(spki)
        require(info.algorithm.algorithm == X9ObjectIdentifiers.id_ecPublicKey &&
            info.algorithm.parameters == X9ObjectIdentifiers.prime256v1)
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
        require(key.params.order == P256.order && key.encoded.contentEquals(spki))
        return key
    }

    companion object {
        /** Reloads the run's exact CA certificate before constructing the authority. */
        fun persistedRoot(statePath: Path, runId: String): ByteArray? =
            DeviceSigningState.read(statePath)?.let { snapshot ->
                require(DeviceSigningState.text(snapshot["run"]) == runId) { "SIGNING_CA_STATE_INVALID" }
                decodeB64Url(DeviceSigningState.text(snapshot["root"]), "root")
            }

        private val HEX_DIGEST = Regex("[a-f0-9]{64}")
        private val P256 = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }

        private inline fun <T> validated(reason: String, action: () -> T): T = try {
            action()
        } catch (failure: Exception) {
            throw IllegalArgumentException(reason, failure)
        }
    }
}

internal class PrecreatedSyntheticAdapter(
    private val delegate: SecureKeyAdapter,
    private val expectedKeyId: String,
    private val precreated: OpaqueKeyHandle,
) : SecureKeyAdapter {
    private var supplied = false
    override val lane: KeyLane get() = delegate.lane
    override val assuranceClaim: AssuranceClaim get() = delegate.assuranceClaim

    override fun createSigningKey(keyId: String): OpaqueKeyHandle {
        require(!supplied && keyId == expectedKeyId) { "PRECREATED_KEY_BINDING_REJECTED" }
        supplied = true
        return precreated
    }

    override fun publicKey(handle: OpaqueKeyHandle): ByteArray = delegate.publicKey(handle)
    override fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization =
        delegate.freshAuthorization(handle, operation, sequence)
    override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray =
        delegate.sign(handle, authorization, payload)
    override fun destroy(handle: OpaqueKeyHandle) = delegate.destroy(handle)
}
