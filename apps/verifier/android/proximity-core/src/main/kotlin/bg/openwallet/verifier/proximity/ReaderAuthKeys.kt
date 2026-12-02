package bg.openwallet.verifier.proximity

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.HolderReaderAuthVerifier
import bg.openwallet.androidwallet.HolderReaderBinding
import bg.openwallet.androidwallet.HolderReaderKeyPurpose
import bg.openwallet.androidwallet.X509Certificates
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/** Only a public key and a signing operation cross the Android Keystore boundary. */
interface ReaderAuthKey {
    val publicKey: PublicKey
    fun signEs256Der(message: ByteArray): ByteArray
}

fun interface ReaderAuthKeyStore {
    fun open(alias: String): ReaderAuthKey?
}

/** Public material from a trusted RP registration, bound to an existing local alias. */
data class ReaderAuthRegistration(
    val alias: String,
    val rpId: String,
    val serviceInstanceId: String,
    val certificateReference: String,
    val leaf: X509Certificate,
    val acceptedRoot: X509Certificate,
) {
    internal val holderBinding get() = HolderReaderBinding(
        rpId, serviceInstanceId, certificateReference, HolderReaderKeyPurpose.READER_AUTH_ONLY,
    )
}

class AndroidReaderAuthKeyStore : ReaderAuthKeyStore {
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @Suppress("DEPRECATION")
    override fun open(alias: String): ReaderAuthKey? {
        val entry = store().getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
        val privateKey = entry.privateKey
        check(privateKey.encoded == null && privateKey.format == null)
        val keyInfo = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            .getKeySpec(privateKey, KeyInfo::class.java)
        val securityLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            keyInfo.securityLevel
        } else {
            KeyProperties.SECURITY_LEVEL_UNKNOWN
        }
        check(
            isHardwareBackedReaderKey(
                sdkInt = Build.VERSION.SDK_INT,
                isInsideSecureHardware = keyInfo.isInsideSecureHardware,
                securityLevel = securityLevel,
                origin = keyInfo.origin,
                purposes = keyInfo.purposes,
            ),
        ) { "Reader auth key is not hardware-backed" }
        X509Certificates.requireP256(entry.certificate.publicKey)
        return object : ReaderAuthKey {
            override val publicKey = entry.certificate.publicKey

            override fun signEs256Der(message: ByteArray): ByteArray =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(privateKey)
                    update(message)
                    sign()
                }
        }
    }

    /** The demo has a dedicated alias. Opening a bootstrap alias never creates or replaces it. */
    @Synchronized
    fun prepareDemoKey(): ReaderAuthKey {
        open(DEMO_ALIAS)?.let { return it }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(
                KeyGenParameterSpec.Builder(DEMO_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build(),
            )
            generateKeyPair()
        }
        return checkNotNull(open(DEMO_ALIAS))
    }

    companion object {
        const val DEMO_ALIAS = "bgow.age-check.demo.readerauth.v1"
    }
}

internal fun isHardwareBackedReaderKey(
    sdkInt: Int,
    isInsideSecureHardware: Boolean,
    securityLevel: Int,
    origin: Int,
    purposes: Int,
): Boolean {
    if (origin != KeyProperties.ORIGIN_GENERATED) return false
    if ((purposes and KeyProperties.PURPOSE_SIGN) == 0) return false
    return if (sdkInt >= Build.VERSION_CODES.S) {
        securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
            securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
    } else {
        isInsideSecureHardware
    }
}

internal sealed interface PresentedReaderAuth {
    data object Unset : PresentedReaderAuth
    data class Certificate(val leaf: X509Certificate?) : PresentedReaderAuth
}

/** Typed reader-side refusal; [code] is the display-safe reason surfaced by the verifier UI. */
class ReaderRefused(val code: RefusalCode) : IllegalArgumentException("Reader refused: $code")

internal class ReaderAuthenticator(private val keys: ReaderAuthKeyStore) {
    fun authenticate(
        registration: ReaderAuthRegistration,
        presented: PresentedReaderAuth,
        input: ByteArray,
        eraser: ProximitySessionEraser,
    ): ByteArray {
        val leaf = when (presented) {
            PresentedReaderAuth.Unset -> throw ReaderRefused(RefusalCode.READER_AUTH_UNSET)
            is PresentedReaderAuth.Certificate ->
                presented.leaf ?: throw ReaderRefused(RefusalCode.READER_CERTIFICATE_MISSING)
        }
        val key = keys.open(registration.alias) ?: throw ReaderRefused(RefusalCode.READER_KEY_UNAVAILABLE)
        if (!key.publicKey.encoded.contentEquals(registration.leaf.publicKey.encoded)) {
            throw ReaderRefused(RefusalCode.READER_KEY_MISMATCH)
        }
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1) to CborEncoding.integer(-7))
        val signatureInput = eraser.own(CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(input),
        ))
        val signature = eraser.own(EcdsaP1363.derToP1363(eraser.own(key.signEs256Der(signatureInput))))
        val detached = eraser.own(CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(signature),
        ))
        try {
            HolderReaderAuthVerifier.verify(registration.holderBinding, input, detached, leaf, registration.acceptedRoot)
        } catch (_: CertificateExpiredException) {
            throw ReaderRefused(RefusalCode.READER_CERTIFICATE_EXPIRED)
        } catch (_: CertificateNotYetValidException) {
            throw ReaderRefused(RefusalCode.READER_CERTIFICATE_NOT_YET_VALID)
        } catch (_: IllegalArgumentException) {
            if (!chainsTo(leaf, registration.acceptedRoot)) {
                throw ReaderRefused(RefusalCode.READER_CERTIFICATE_FOREIGN_ROOT)
            }
            throw ReaderRefused(RefusalCode.READER_AUTH_INVALID)
        }
        if (leaf != registration.leaf) throw ReaderRefused(RefusalCode.READER_CERTIFICATE_UNREGISTERED)
        return detached
    }

    private fun chainsTo(leaf: X509Certificate, root: X509Certificate): Boolean {
        if (leaf.issuerX500Principal != root.subjectX500Principal) return false
        return try {
            leaf.verify(root.publicKey)
            true
        } catch (_: GeneralSecurityException) {
            false
        }
    }
}
