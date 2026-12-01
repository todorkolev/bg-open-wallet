package bg.openwallet.infra.iam.keycloakopskeys

import java.io.IOException
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.ServiceLoader
import org.keycloak.crypto.SignatureProviderFactory
import org.keycloak.keys.KeyProviderFactory

private class Fixture {
    var now = Instant.parse("2026-11-27T00:00:00Z")
    val old = pair()
    val next = pair()
    val first = PublicPin(1, old.public as ECPublicKey)
    val second = PublicPin(2, next.public as ECPublicKey)
    var pins = PinSet(first)
    var failure = false
    var wrongSignature = false
    var current: KeyPair = old
    var calls = 0
    val signer = WorkforceSigner(WorkforceKeyHandle { input ->
        calls++
        if (failure) throw IOException("fake broker offline")
        val pin = PublicPin(1, current.public as ECPublicKey)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(current.private)
            update(if (wrongSignature) byteArrayOf(0) else input)
            sign()
        }
        BrokerSignature(pin.kid, signature, current.public.encoded)
    }, { pins }, { now })

    fun rotate() {
        pins = PinSet(second, first, now.plusSeconds(900))
        current = next
    }

    private fun pair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
}

private fun refuses(block: () -> Unit) {
    check(runCatching(block).exceptionOrNull() is IOException)
}

private val input = "signed token input".toByteArray()

private fun noExportOrSignatureCache() {
    val f = Fixture()
    val pin = f.signer.activeForIssuance()
    check(f.calls == 1 && pin.key == f.old.public)
    check(f.signer.activeForIssuance() == pin && f.calls == 1)
    repeat(2) {
        val signature = f.signer.sign(pin.kid, input)
        check(Signature.getInstance("SHA256withECDSA").run { initVerify(pin.key); update(input); verify(signature) })
    }
    check(f.calls == 3)
    f.wrongSignature = true
    refuses { f.signer.sign(pin.kid, input) }
    val temp = Files.createTempFile("public-workforce-pin", ".txt")
    try {
        val encode = Base64.getUrlEncoder().withoutPadding()
        Files.writeString(temp, "1 ${encode.encodeToString(f.old.public.encoded)}\n")
        check(readPublicPins(temp) == PinSet(f.first))
        Files.writeString(temp, "1 ${encode.encodeToString(f.old.private.encoded)}\n")
        check(runCatching { readPublicPins(temp) }.isFailure)
    } finally {
        Files.delete(temp)
    }
}

private fun outageKeepsVerificationOnly() {
    val f = Fixture()
    val pin = f.signer.activeForIssuance()
    val signature = f.signer.sign(pin.kid, input)
    f.failure = true
    refuses { f.signer.sign(pin.kid, input) }
    refuses { f.signer.activeForIssuance() }
    check(f.signer.publicKeys() == listOf(pin))
    check(Signature.getInstance("SHA256withECDSA").run {
        initVerify(f.signer.publicKeys().single().key)
        update(input)
        verify(signature)
    })
    f.failure = false
    check(f.signer.activeForIssuance() == pin)
}

private fun overlapAndExpiry() {
    val f = Fixture()
    val before = f.signer.activeForIssuance()
    val oldSignature = f.signer.sign(before.kid, input)
    f.rotate()
    val after = f.signer.activeForIssuance()
    check(after == f.second && f.signer.publicKeys() == listOf(f.second, f.first))
    refuses { f.signer.sign(before.kid, input) }
    check(Signature.getInstance("SHA256withECDSA").run {
        initVerify(f.signer.publicKeys().last().key)
        update(input)
        verify(oldSignature)
    })
    f.now = f.now.plusSeconds(900)
    check(f.signer.publicKeys() == listOf(after))
}

private fun rollbackAndPinSubstitutionFailClosed() {
    val f = Fixture()
    check(f.signer.activeForIssuance() == f.first)
    f.rotate()
    check(f.signer.activeForIssuance() == f.second)
    val rotated = f.pins
    f.pins = PinSet(f.first)
    f.current = f.old
    refuses { f.signer.activeForIssuance() }
    check(f.signer.publicKeys() == listOf(f.second, f.first))
    f.pins = rotated
    refuses { f.signer.sign(f.second.kid, input) }
    f.pins = PinSet(PublicPin(2, f.old.public as ECPublicKey))
    refuses { f.signer.activeForIssuance() }
    check(f.signer.publicKeys() == listOf(f.second, f.first))
}

private fun rotationDuringActiveTokenIssuanceAndBoundedSkew() {
    // 1. Producer prepares rotation with a bounded propagation buffer (+60s).
    //    Active token issuance continues before the rotated pin reaches Keycloak.
    val f = Fixture()
    val before = f.signer.activeForIssuance()
    f.signer.sign(before.kid, input)
    val rotationStartedAt = f.now
    val bufferedPreviousUntil = rotationStartedAt.plusSeconds(900 + 60)
    // Another token is minted 20s later, right before the rotated pin file lands.
    f.now = rotationStartedAt.plusSeconds(20)
    val inFlightSignature = f.signer.sign(before.kid, input)
    // At t+25s Keycloak observes the rotated pin (previousUntil = t+960s, within now+15m+2m and >= lastIssuedAt+15m).
    f.now = rotationStartedAt.plusSeconds(25)
    f.pins = PinSet(f.second, f.first, bufferedPreviousUntil)
    f.current = f.next
    val after = f.signer.activeForIssuance()
    check(after == f.second && f.signer.publicKeys() == listOf(f.second, f.first))
    check(Signature.getInstance("SHA256withECDSA").run {
        initVerify(f.signer.publicKeys().last().key)
        update(input)
        verify(inFlightSignature)
    })

    // 2. Overlap exceeding 15m + MAX_ROTATION_PROPAGATION_SKEW (2m) is still rejected.
    val fExcessive = Fixture()
    check(fExcessive.signer.activeForIssuance() == fExcessive.first)
    fExcessive.pins = PinSet(fExcessive.second, fExcessive.first, fExcessive.now.plusSeconds(900 + 120 + 1))
    fExcessive.current = fExcessive.next
    refuses { fExcessive.signer.activeForIssuance() }
    check(fExcessive.signer.publicKeys() == listOf(fExcessive.first))

    // 3. Overlap shorter than lastIssuedAt + 15m is still rejected.
    val fTooShort = Fixture()
    val firstPin = fTooShort.signer.activeForIssuance()
    val issuedAt = fTooShort.now
    fTooShort.signer.sign(firstPin.kid, input)
    fTooShort.now = issuedAt.plusSeconds(10)
    fTooShort.pins = PinSet(fTooShort.second, fTooShort.first, issuedAt.plusSeconds(899))
    fTooShort.current = fTooShort.next
    refuses { fTooShort.signer.activeForIssuance() }
    check(fTooShort.signer.publicKeys() == listOf(fTooShort.first))
}

private fun stagedSpiLoads() {
    check(System.getProperty("java.specification.version") == "21")
    val keys = ServiceLoader.load(KeyProviderFactory::class.java).stream()
        .filter { it.type() == OpsKeysProviderFactory::class.java }.findFirst().orElseThrow().get()
    val signature = ServiceLoader.load(SignatureProviderFactory::class.java).stream()
        .filter { it.type() == OpsKeysEs256Factory::class.java }.findFirst().orElseThrow().get()
    check(keys.id == REALM_KEY_PROVIDER && signature.id == ES256 && signature.order() == 100)
}

fun main() {
    listOf(
        "ops-keys-no-private-key-export-or-signature-cache" to ::noExportOrSignatureCache,
        "ops-keys-outage-preserves-pinned-verification" to ::outageKeepsVerificationOnly,
        "ops-keys-rotation-overlap-and-expiry" to ::overlapAndExpiry,
        "ops-keys-rotation-during-active-issuance-and-bounded-skew" to ::rotationDuringActiveTokenIssuanceAndBoundedSkew,
        "ops-keys-rollback-and-pin-substitution-refused" to ::rollbackAndPinSubstitutionFailClosed,
        "ops-keys-build-registers-key-and-signature-spis" to ::stagedSpiLoads,
    ).forEach { (name, test) -> test(); println("PASS $name") }
}
