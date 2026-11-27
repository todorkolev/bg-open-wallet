package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private class OverlapClock(private var now: Instant = Instant.parse("2026-08-30T12:00:00Z")) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advance(duration: Duration) { now = now.plus(duration) }
}

internal data class RealNotificationObservation(
    val destination: String,
    val template: String,
    val oneTimeReference: String,
    val afterFiveFailures: NotificationDelivery,
    val afterTwentyFiveHours: NotificationDelivery,
    val lifecycleProgress: TerminalProgress,
)

internal fun driveRealNotificationContract(): RealNotificationObservation {
    val clock = OverlapClock()
    val secret = ByteArray(32) { (it + 31).toByte() }
    val factor = overlapKeyPair()
    val service = WalletLifecycleService(clock, secret)
    service.registerUnit(
        LifecycleUnit(
            "account-notice", "unit-notice", "device-notice", UnitState.OPERATIONAL,
            setOf(AccountApprovedPublicKey("notice-key", overlapKeyPair().public.toOverlapJwk().canonicalJson())),
            setOf(AccountApprovedAttestation("notice-attestation", "notice-key")),
            WebAuthnCredential("factor-notice", factor.public.toOverlapJwk(), 0),
        ),
    )
    var signCount = 0
    fun assertion(): HolderAssertion {
        val challenge = service.issueChallenge("account-notice", "unit-notice", "source-notice")
        val client = Json.objectOf(
            "challenge" to Json.quote(challenge.challenge),
            "crossOrigin" to "false",
            "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
            "type" to Json.quote("webauthn.get"),
        ).toByteArray(StandardCharsets.UTF_8)
        signCount += 1
        val auth = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
            byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(signCount).array()
        return HolderAssertion(
            "terminal-notice", "unit-notice", "account-notice", "factor-notice", challenge.challengeId,
            "source-notice", client, auth, overlapSign(factor.private, auth + Encoding.sha256(client)),
        )
    }
    val terminal = service.terminalize(TerminalCommand("terminal-notice", assertion(), "binding-notice"))
    check(terminal.progress == TerminalProgress.COMPLETE)
    var observedDestination = ""
    var observedTemplate = ""
    var observedReference = ""
    val sink = object : SyntheticNotificationSink {
        override val endpoint = WalletLifecycleService.SYNTHETIC_MAILBOX_ENDPOINT
        override val boundary = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY
        override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
            observedDestination = destination
            observedTemplate = template
            observedReference = oneTimeReference
            return false
        }
    }
    val advances = listOf(Duration.ZERO, Duration.ofSeconds(60), Duration.ofSeconds(300), Duration.ofSeconds(900), Duration.ofSeconds(3600))
    var result = service.notificationStatus("terminal-notice")
    advances.forEach { advance ->
        clock.advance(advance)
        result = service.deliverNotification("terminal-notice", sink)
    }
    check(result.delivery == NotificationDelivery.FAILED_FINAL)
    clock.advance(Duration.ofHours(25))
    val afterDeadline = service.notificationStatus("terminal-notice")
    return RealNotificationObservation(
        observedDestination, observedTemplate, observedReference,
        result.delivery, afterDeadline.delivery, afterDeadline.revocationProgress,
    )
}

internal fun driveLifecycleOverlapAttack(): LifecycleRejection {
    val clock = OverlapClock()
    val secret = ByteArray(32) { (it + 11).toByte() }
    val factor = overlapKeyPair()
    val oldDeviceKey = overlapKeyPair().public.toOverlapJwk()
    val oldApprovedKey = AccountApprovedPublicKey("old-device-key", oldDeviceKey.canonicalJson())
    val service = WalletLifecycleService(clock, secret)
    service.registerUnit(
        LifecycleUnit(
            "account-overlap", "unit-overlap", "device-overlap", UnitState.OPERATIONAL,
            setOf(oldApprovedKey), setOf(AccountApprovedAttestation("old-attestation", oldApprovedKey.handle)),
            WebAuthnCredential("factor-overlap", factor.public.toOverlapJwk(), 0),
        ),
    )
    val expiry = clock.instant().plus(Duration.ofDays(31))
    val sources = setOf(
        StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia-overlap", 41, expiry),
        StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka-overlap", 42, expiry),
    )
    sources.forEach { service.registerStatusSource("unit-overlap", it) }
    var signCount = 0
    fun assertion(request: String): HolderAssertion {
        val source = "source-$request"
        val challenge = service.issueChallenge("account-overlap", "unit-overlap", source)
        val client = Json.objectOf(
            "challenge" to Json.quote(challenge.challenge),
            "crossOrigin" to "false",
            "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
            "type" to Json.quote("webauthn.get"),
        ).toByteArray(StandardCharsets.UTF_8)
        signCount += 1
        val auth = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
            byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(signCount).array()
        return HolderAssertion(
            request, "unit-overlap", "account-overlap", "factor-overlap", challenge.challengeId, source,
            client, auth, overlapSign(factor.private, auth + Encoding.sha256(client)),
        )
    }
    service.applyUserRequestedHold(UserHoldCommand("hold-overlap", assertion("hold-overlap")))
    val terminal = service.terminalize(TerminalCommand("terminal-overlap", assertion("terminal-overlap"), "binding-overlap"))
    check(terminal.progress == TerminalProgress.TERMINAL_COMMITTED)
    sources.forEachIndexed { index, reference ->
        val unsigned = AuthenticatedDownstreamReceipt(
            "source-receipt-$index", "terminal-overlap", DownstreamReceiptKind.SOURCE_INVALIDATED,
            reference.identity(), clock.instant(), byteArrayOf(),
        )
        service.recordDownstreamReceipt(
            AuthenticatedDownstreamReceipt(
                unsigned.receiptId, unsigned.commandId, unsigned.kind, unsigned.subject, unsigned.observedAt,
                overlapHmac(secret, unsigned.authenticatedBytes()),
            ),
        )
    }
    check(service.terminalStatus("terminal-overlap").progress == TerminalProgress.COMPLETE)

    val freshRecovery = overlapKeyPair()
    val successorKeys = setOf(oldApprovedKey)
    val successorAttestations = setOf(AccountApprovedAttestation("fresh-attestation", oldApprovedKey.handle))
    val wia = StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia-successor", 91, expiry)
    val kas = listOf(StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka-successor", 92, expiry))
    val command = ReplacementBootstrap(
        "replacement-overlap", "replacement-receipt-overlap", "unit-overlap", "successor-overlap", "successor-device",
        "account-overlap", WebAuthnCredential("fresh-recovery", freshRecovery.public.toOverlapJwk(), 0),
        successorKeys, successorAttestations, assertion("replacement-overlap"),
    )
    val unsignedEvidence = AuthenticatedReplacementReceipt(
        command.bootstrapReceiptId, command.accountHandle, command.predecessorUnitHandle, command.successorUnitHandle,
        WalletLifecycleService.PID_ISSUER, "pid-reissuance-overlap", wia, kas, successorKeys,
        successorAttestations, clock.instant(), byteArrayOf(), command.recoveryBinding(),
    )
    service.recordReplacementReceipt(
        AuthenticatedReplacementReceipt(
            unsignedEvidence.receiptId, unsignedEvidence.accountHandle, unsignedEvidence.predecessorUnitHandle,
            unsignedEvidence.successorUnitHandle, unsignedEvidence.issuer, unsignedEvidence.pidReissuanceReference,
            unsignedEvidence.wia, unsignedEvidence.kas, unsignedEvidence.approvedKeys,
            unsignedEvidence.approvedAttestations, unsignedEvidence.observedAt,
            overlapHmac(secret, unsignedEvidence.authenticatedBytes()), unsignedEvidence.replacementBinding,
        ),
    )
    return try {
        service.admitSuccessor(command)
        error("overlapping successor was accepted")
    } catch (refused: LifecycleRejected) {
        refused.reason
    }
}

private fun overlapHmac(secret: ByteArray, bytes: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(secret, "HmacSHA256"))
    doFinal(bytes)
}

private fun overlapKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun java.security.PublicKey.toOverlapJwk(): P256PublicJwk {
    val point = (this as ECPublicKey).w
    return P256PublicJwk(Encoding.base64Url(point.affineX.overlapFixed32()), Encoding.base64Url(point.affineY.overlapFixed32()))
}

private fun BigInteger.overlapFixed32(): ByteArray {
    val raw = toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("P-256 coordinate overflow")
    }
}

private fun overlapSign(privateKey: PrivateKey, bytes: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(privateKey)
    update(bytes)
    sign()
}
