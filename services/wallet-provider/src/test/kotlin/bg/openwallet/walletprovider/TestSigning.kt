package bg.openwallet.walletprovider

import java.math.BigInteger
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

internal object TestSigningMaterial {
    private const val WIA_ROOT = "MIIBnzCCAUWgAwIBAgIUMrqdtwwZDz+DnT9ATcM+9jOS/wMwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSQkdPVyBUZXN0IFdJQSBSb290MB4XDTI2MDgyMzA3MzYzMVoXDTM2MDgyMDA3MzYzMVowHTEbMBkGA1UEAwwSQkdPVyBUZXN0IFdJQSBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEm8wYYCwx2JvD7WfKptZabNwccwGZSgHWXbF73dGrkox5EG/ARROMagQJJRfqFq6TexnoMF2XixdPSA9DUwz+UKNjMGEwHQYDVR0OBBYEFAqmI57AAKYN0vQj64dRo8L3Rof7MB8GA1UdIwQYMBaAFAqmI57AAKYN0vQj64dRo8L3Rof7MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCgqs2bniqOL+BT5EBWmHWUii9+idYtazMJ5DLqQQYh2gIgTIZObLVmq/BXkgybkH9I4EsJ4y71e/iyAA8dEuKuKE0="
    private const val WIA_LEAF = "MIIBtDCCAVmgAwIBAgIUUQ0CxH/NZ5cjYXHbLuawX0GjuIcwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSQkdPVyBUZXN0IFdJQSBSb290MB4XDTI2MDgyMzA3MzYzMVoXDTM2MDgyMDA3MzYzMVowHzEdMBsGA1UEAwwUQkdPVyBUZXN0IFdJQSBTaWduZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT0bK0JkK6uHzy4DukeTwb/+ZAIviSzD55GkPhDwfpNHqB6I7iD5r8xrGZxRVUIMwmsXWggmvLgm/KIB7HELi7Ao3UwczAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAzAdBgNVHQ4EFgQUa9Jtr+8gTJnPEJ1YROkmxabcEcgwHwYDVR0jBBgwFoAUCqYjnsAApg3S9CPrh1GjwvdGh/swCgYIKoZIzj0EAwIDSQAwRgIhAOZsdCPRVKdzf5zpl5ixxWpCmngvcz0KMZtXHHjEGUzHAiEAi4OkAHfyrSFnonT5uNFjitbhaiycqEogb4YgdTH4YeY="
    private const val KA_ROOT = "MIIBnDCCAUOgAwIBAgIUcMFCQ/tDSH46MU4MtfMIfpLVE7swCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRQkdPVyBUZXN0IEtBIFJvb3QwHhcNMjYwODIzMDczNjMxWhcNMzYwODIwMDczNjMxWjAcMRowGAYDVQQDDBFCR09XIFRlc3QgS0EgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBL7qKNj7X+PZmuGW/Du8yas6NRHIypXSVZX2kfijPiThLyqrsUD4tNjoDcv/20Xx36L1dGUXumDKwJCoFERPIyjYzBhMB0GA1UdDgQWBBTC16ThTQDZFnEJugHLGBut+RabLTAfBgNVHSMEGDAWgBTC16ThTQDZFnEJugHLGBut+RabLTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNHADBEAiA4RgtkQ8ltMjf/g++7U1eekuKb2Vf/OAm9g8rGa6P4gQIgMN54TUC6OFfGO2nb4cqkMCv8gS2iD7QhPXBk0dgiVc4="
    private const val KA_LEAF = "MIIBsjCCAVegAwIBAgIUQWwtaIHsxeLr5bc7PYcB3uTZ/FIwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRQkdPVyBUZXN0IEtBIFJvb3QwHhcNMjYwODIzMDczNjMxWhcNMzYwODIwMDczNjMxWjAeMRwwGgYDVQQDDBNCR09XIFRlc3QgS0EgU2lnbmVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEneimyRDl0Gii/KFULBSi+uTu8S00azTiE8HtkA/1+QQ98RJCgM5L3Zz1Pc3UzxnhSU+CXNRwoWS8zIhIWKYTX6N1MHMwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwMwHQYDVR0OBBYEFHVC5H2ITFV/7Wod52qgGd6lJD4hMB8GA1UdIwQYMBaAFMLXpOFNANkWcQm6AcsYG635FpstMAoGCCqGSM49BAMCA0kAMEYCIQCCg6GjqWcZb1qQ0cjvEdsfjarni2mL+ghg7BYuGkbMkAIhALecDPZAuC8uIRr/DImQzl7Y9+hR2WoTBDYtKrNgueuI"
    private const val WIA_PRIVATE = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOJHWa1r34yE+SIlqF81nPJgqG7+1/yOjzTs5JOuDuuChRANCAAT0bK0JkK6uHzy4DukeTwb/+ZAIviSzD55GkPhDwfpNHqB6I7iD5r8xrGZxRVUIMwmsXWggmvLgm/KIB7HELi7A"
    private const val KA_PRIVATE = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgCuJMBRoME063peScWuLrTP+63Kgs68vRaeyKavMI1CmhRANCAASd6KbJEOXQaKL8oVQsFKL65O7xLTRrNOITwe2QD/X5BD3xEkKAzkvdnPU9zdTPGeFJT4Jc1HChZLzMiEhYphNf"

    private const val W2W_ROOT = "MIIBTzCB9aADAgECAgEBMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEkJHT1cgVGVzdCBXMlcgUm9vdDAeFw0yNjA4MjMwMDAwMDBaFw0yNjA5MjIwMDAwMDBaMB0xGzAZBgNVBAMMEkJHT1cgVGVzdCBXMlcgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLKzQ2YM1Y78tMh9xcrzpXyDecgyhyCO1zV6/iueMWV+prNNoq0aj6MgRa/lcyUOg5R/Z2ojl6EgNsq3/0PFxHmjJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0kAMEYCIQCbaXHfEQ4iSKLO8QYFV4jPAeJTt3OTEhevIMuJuXvSWAIhAM9kILS+gJRktBi7vyQQbZm42DA9NbCx6b9STkPCjq1F"
    private const val W2W_READER = "MIIBXzCCAQWgAwIBAgIBAjAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJCR09XIFRlc3QgVzJXIFJvb3QwHhcNMjYwODIzMDAwMDAwWhcNMjYwOTIyMDAwMDAwWjAfMR0wGwYDVQQDDBRCR09XIFRlc3QgVzJXIFJlYWRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPxWDX1WBMXoywhFX8u193w5g72SR5p7u767PxN9mD3R6scXHvtkw/D028BjMIZIX9uWWfzqwm5GSgCvN5jgAdSjNDAyMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBIGA1UdJQQLMAkGByiBjF0FAQYwCgYIKoZIzj0EAwIDSAAwRQIgA2puQq9joMHUi53NGWMGb58KacJHRpxRuvC3Y24etE0CIQDaPgy/F51YjzfnyONl2XteMccfbrn5vJEDy4JUDrdCRQ=="
    private const val W2W_READER_2 = "MIIBYTCCAQegAwIBAgIBAzAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJCR09XIFRlc3QgVzJXIFJvb3QwHhcNMjYwODIzMDAwMDAwWhcNMjYwOTIyMDAwMDAwWjAhMR8wHQYDVQQDDBZCR09XIFRlc3QgVzJXIFJlYWRlciAyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOdYw/Jkanfb6164bT8e360DLVw32oGwwYI5Sd1lp3wCYTUTJPQZ2bHojkSPh+kTeanW9Y3Xe9wvFaFKPPROzXaM0MDIwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEgYDVR0lBAswCQYHKIGMXQUBBjAKBggqhkjOPQQDAgNIADBFAiEA3Xa5ua2SGNMwQ+wA7L3ByUvy8sAnYn62KKvQF4qake0CID+tzILJxEiAj305L6wxo72PDdlioW6Ipz2DHjWvw1p1"
    private const val W2W_STATUS = "MIIBSjCB8aADAgECAgEEMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEkJHT1cgVGVzdCBXMlcgUm9vdDAeFw0yNjA4MjMwMDAwMDBaFw0yNjA5MjIwMDAwMDBaMB8xHTAbBgNVBAMMFEJHT1cgVGVzdCBXMlcgU3RhdHVzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESiw5N7Dm4HbQSzDtaIFb5XLGhjNSsnhcAFcG6QoCPySZFbdG5VbymLFnAw21wOAnP63/Y2Hu01ZNrsncpp4lIqMgMB4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwCgYIKoZIzj0EAwIDSAAwRQIhAMWrwivAnQFk+ADqdL4xKZsAcvlES7M2JwnA1WO+GoabAiBVdtitIXfedo/3UpD/X17wcjZFBSspUF6vd5FgnYiY7w=="
    private const val W2W_STATUS_PRIVATE = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQqClOLex+iGI+oIkUeu/tYW7P7xlMGzJp6CZH6Em1GOhRANCAARKLDk3sObgdtBLMO1ogVvlcsaGM1KyeFwAVwbpCgI/JJkVt0blVvKYsWcDDbXA4Cc/rf9jYe7TVk2uydymniUi"

    val wiaLeaf: String = WIA_LEAF
    val wiaRoot: String = WIA_ROOT
    val kaLeaf: String = KA_LEAF
    val kaRoot: String = KA_ROOT
    val wiaSigner = SignerBinding("wp-wia-signer", listOf(WIA_LEAF), WIA_ROOT)
    val kaSigner = SignerBinding("wp-ka-signer", listOf(KA_LEAF), KA_ROOT)
    val cleanupSigner = SignerBinding("wp-wia-signer", listOf(WIA_LEAF), WIA_ROOT)

    val verifierReader = SignerBinding("reader-auth-fixture", listOf(W2W_READER), W2W_ROOT)
    val secondVerifierReader = SignerBinding("reader-auth-fixture-2", listOf(W2W_READER_2), W2W_ROOT)
    val verifierStatusSigner = SignerBinding("wp-verifier-status-signer", listOf(W2W_STATUS), W2W_ROOT)

    private val privateKeys = mapOf(
        verifierStatusSigner.logicalKeyId to decodePrivate(W2W_STATUS_PRIVATE),
        wiaSigner.logicalKeyId to decodePrivate(WIA_PRIVATE),
        kaSigner.logicalKeyId to decodePrivate(KA_PRIVATE),
        cleanupSigner.logicalKeyId to decodePrivate(WIA_PRIVATE),
    )

    fun sign(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(privateKeys.getValue(logicalKeyId))
            update(signingInput)
            sign()
        }
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        if (s <= P256_ORDER.shiftRight(1)) return signature
        return signature.copyOfRange(0, 32) + unsigned32(P256_ORDER.subtract(s))
    }

    private fun decodePrivate(value: String): PrivateKey = KeyFactory.getInstance("EC")
        .generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(value)))

    private fun unsigned32(value: BigInteger): ByteArray {
        val encoded = value.toByteArray().let { if (it.size == 33 && it[0] == 0.toByte()) it.copyOfRange(1, 33) else it }
        return ByteArray(32).also { encoded.copyInto(it, 32 - encoded.size) }
    }
}

internal open class TestKeyOperations : KeyOperations {
    @Volatile var available = true
    val signingInputs = mutableListOf<Pair<String, ByteArray>>()

    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        signingInputs += logicalKeyId to signingInput.copyOf()
        return TestSigningMaterial.sign(logicalKeyId, signingInput.copyOf())
    }

    override fun ready(): Boolean = available
}

internal fun testWalletProviderConfig(
    clock: java.time.Clock,
    pidCleanupKey: PublicKey? = null,
    plannedTeardown: java.time.Instant = clock.instant().plusSeconds(86_400),
    issuerNonceVerificationKeys: Map<String, PublicKey> = emptyMap(),
) = WalletProviderConfig(
    profileId = "onboarding-synthetic-v1",
    clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
    runId = "AAAAAAAAAAAAAAAAAAAAAA",
    plannedTeardown = plannedTeardown,
    statusRootNotAfter = clock.instant().plusSeconds(61L * 86_400),
    wiaStatusUri = "https://status.bg-open-wallet.test/wia/test",
    kaStatusUri = "https://status.bg-open-wallet.test/ka/test",
    certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
    walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
    walletVersion = "synthetic-test-v1",
    walletLink = "https://wallet.bg-open-wallet.test/info",
    wiaSigner = TestSigningMaterial.wiaSigner,
    kaSigner = TestSigningMaterial.kaSigner,
    cleanupSigner = TestSigningMaterial.cleanupSigner,
    expectedIssuers = IssuanceKind.entries.associateWith {
        if (it == IssuanceKind.PROOF_OF_AGE) "https://attest.bg-open-wallet.test" else "https://pid.bg-open-wallet.test"
    },
    issuerCallbackSecret = ByteArray(32),
    pidCleanupWorkloadKey = pidCleanupKey,
    issuerNonceVerificationKeys = issuerNonceVerificationKeys,
    syntheticWireHighCompat = true,
)
