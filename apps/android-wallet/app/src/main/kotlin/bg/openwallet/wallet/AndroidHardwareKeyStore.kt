package bg.openwallet.wallet

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

internal enum class WalletKeyPurpose(val aliasPrefix: String, val requiresBiometric: Boolean) {
    UNIT_POP("bgow.physical.unit.", false),
    CREDENTIAL_HOLDER("bgow.physical.holder.", true),
}

internal const val SIGNING_ALIAS_PREFIX = "bgow.physical.sign."

internal interface HardwareKeyBackend {
    val hasStrongBox: Boolean
    fun aliases(): List<String>
    fun contains(alias: String): Boolean
    fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?): ByteArray
    fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel? = null): Boolean
    fun certificateChain(alias: String): List<ByteArray>
    fun publicKey(alias: String): ByteArray
    fun signer(alias: String): Signature
    fun destroy(alias: String)
}

internal class StrongBoxUnavailable(cause: Exception? = null) : Exception(cause)

internal class AndroidHardwareKeyStore(
    private val backend: HardwareKeyBackend,
    private val consumeChallenge: (String) -> Boolean,
    private val authenticate: (Signature) -> Unit,
    private val keyScope: String? = null,
) {
    constructor(context: Context, prompt: PlatformSigningPrompt) : this(
        AndroidHardwareKeyBackend(context),
        { fingerprint ->
            // Atomic and durable across process and activity recreation. Keep spent challenges after key deletion.
            val directory = File(context.noBackupFilesDir, "physical-attestation-challenges")
            check(directory.mkdirs() || directory.isDirectory)
            File(directory, fingerprint).createNewFile()
        },
        prompt::authenticate,
    )

    fun scoped(scope: String): AndroidHardwareKeyStore =
        AndroidHardwareKeyStore(backend, consumeChallenge, authenticate, scope)

    fun create(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        attestationChallenge: ByteArray,
    ): HardwareKeyAttestation = synchronized(lock) {
        val challenge = attestationChallenge.copyOf()
        require(challenge.size in 16..128) { "Invalid Android key attestation challenge length" }
        val alias = alias(unitId, purpose, keyId)
        require(!backend.contains(alias)) { "Duplicate wallet key" }
        require(consumeChallenge(digest(challenge))) { "Android key attestation challenge already used" }
        generateHardwareKey(backend, alias, purpose.requiresBiometric, challenge) { spki, level ->
            PhysicalKeyAttestationParser.read(keyId, spki, level, challenge, backend.certificateChain(alias))
        }
    }

    /** Resumes a locally staged activation if Android stopped before the wire request was saved. */
    fun stageUnitActivation(unitId: String, keyId: String, challenge: ByteArray): HardwareKeyAttestation = synchronized(lock) {
        val purpose = WalletKeyPurpose.UNIT_POP
        val alias = alias(unitId, purpose, keyId)
        if (!backend.contains(alias)) return@synchronized create(unitId, purpose, keyId, challenge)
        val candidates = HardwareSecurityLevel.entries.filter { backend.isHardware(alias, false, it) }
        check(candidates.isNotEmpty()) { "Staged hardware wallet key unavailable" }
        val spki = backend.publicKey(alias)
        val chain = backend.certificateChain(alias)
        var lastError: Exception? = null
        for (level in candidates) {
            try {
                return@synchronized PhysicalKeyAttestationParser.read(keyId, spki, level, challenge, chain)
            } catch (error: Exception) {
                lastError = error
            }
        }
        throw checkNotNull(lastError) { "Staged hardware wallet key unavailable" }
    }

    fun unitPublicKey(unitId: String, keyId: String): ByteArray = synchronized(lock) {
        val alias = resolveSigningAlias(unitId, WalletKeyPurpose.UNIT_POP, keyId)
        check(backend.isHardware(alias, WalletKeyPurpose.UNIT_POP.requiresBiometric)) { "Hardware wallet key unavailable" }
        backend.publicKey(alias)
    }

    fun sign(unitId: String, purpose: WalletKeyPurpose, keyId: String, payload: ByteArray): ByteArray {
        if (!purpose.requiresBiometric) return synchronized(lock) {
            checkedSigner(resolveSigningAlias(unitId, purpose, keyId), purpose).signPayload(payload)
        }
        val message = payload.copyOf()
        val (alias, signature) = synchronized(lock) {
            val resolved = resolveSigningAlias(unitId, purpose, keyId)
            check(resolved !in pending) { "Holder key authorization is already in progress" }
            resolved to checkedSigner(resolved, purpose).also { pending[resolved] = it }
        }
        try {
            authenticate(signature)
            return synchronized(lock) {
                check(pending[alias] === signature && backend.contains(alias)) {
                    "Holder key was destroyed during authorization"
                }
                signature.signPayload(message)
            }
        } finally {
            synchronized(lock) { pending.remove(alias, signature) }
        }
    }

    fun destroy(unitId: String, purpose: WalletKeyPurpose, keyId: String, includeLegacy: Boolean = true) = synchronized(lock) {
        val targets = buildList {
            add(alias(unitId, purpose, keyId))
            if (includeLegacy && keyScope != null) add(legacyAlias(unitId, purpose, keyId))
        }
        destroyAliases(targets)
    }

    fun destroyUnit(unitId: String) = synchronized(lock) {
        val prefixes = WalletKeyPurpose.entries.flatMap { purpose ->
            buildList {
                add(unitPrefix(unitId, purpose))
                if (keyScope != null) add(legacyUnitPrefix(unitId, purpose))
            }
        }
        destroyAliases(backend.aliases().filter { alias -> prefixes.any(alias::startsWith) })
    }

    fun reset() = synchronized(lock) {
        destroyAliases(backend.aliases().filter { alias -> WalletKeyPurpose.entries.any { alias.startsWith(it.aliasPrefix) } })
    }

    private fun checkedSigner(alias: String, purpose: WalletKeyPurpose): Signature {
        check(backend.isHardware(alias, purpose.requiresBiometric)) { "Hardware wallet key unavailable" }
        return backend.signer(alias)
    }

    private fun destroyAliases(aliases: List<String>) {
        var failure: Exception? = null
        for (alias in aliases) {
            pending.remove(alias)
            try {
                backend.destroy(alias)
            } catch (error: Exception) {
                if (failure == null) failure = error else failure.addSuppressed(error)
            }
        }
        failure?.let { throw it }
    }

    private fun resolveSigningAlias(unitId: String, purpose: WalletKeyPurpose, keyId: String): String {
        val scopedAlias = alias(unitId, purpose, keyId)
        if (keyScope != null && !backend.contains(scopedAlias)) {
            val legacy = legacyAlias(unitId, purpose, keyId)
            if (backend.contains(legacy)) return legacy
        }
        return scopedAlias
    }

    private fun alias(unitId: String, purpose: WalletKeyPurpose, keyId: String): String =
        unitPrefix(unitId, purpose) + digestIdentifier(keyId)

    private fun legacyUnitPrefix(unitId: String, purpose: WalletKeyPurpose): String =
        purpose.aliasPrefix + digestIdentifier(unitId) + "."

    private fun legacyAlias(unitId: String, purpose: WalletKeyPurpose, keyId: String): String =
        legacyUnitPrefix(unitId, purpose) + digestIdentifier(keyId)

    private fun unitPrefix(unitId: String, purpose: WalletKeyPurpose): String {
        val scopePrefix = keyScope?.let { digest(it.toByteArray(Charsets.UTF_8)) + "." }.orEmpty()
        return purpose.aliasPrefix + scopePrefix + digestIdentifier(unitId) + "."
    }

    private fun digestIdentifier(value: String): String {
        require(value.length in 1..96 && value.all { it in '!'..'~' }) { "Invalid wallet key identifier" }
        return digest(value.toByteArray(Charsets.US_ASCII))
    }

    private fun Signature.signPayload(payload: ByteArray): ByteArray {
        update(payload)
        return sign()
    }

    private companion object {
        // Factories can be recreated while the AndroidKeyStore aliases and biometric operations survive.
        val lock = Any()
        val pending = mutableMapOf<String, Signature>()
    }
}

internal fun <T> generateHardwareKey(
    backend: HardwareKeyBackend,
    alias: String,
    biometric: Boolean,
    challenge: ByteArray?,
    verified: (ByteArray, HardwareSecurityLevel) -> T,
): T {
    val spki: ByteArray
    val expected: HardwareSecurityLevel
    try {
        val strongBoxSpki = if (backend.hasStrongBox) {
            try {
                backend.generate(alias, biometric, strongBox = true, challenge)
            } catch (_: StrongBoxUnavailable) {
                backend.destroy(alias)
                null
            }
        } else null
        if (strongBoxSpki != null) {
            spki = strongBoxSpki
            expected = HardwareSecurityLevel.STRONGBOX
        } else {
            spki = backend.generate(alias, biometric, strongBox = false, challenge)
            expected = HardwareSecurityLevel.TRUSTED_ENVIRONMENT
        }
        check(backend.isHardware(alias, biometric, expected)) {
            "Android key does not satisfy the required hardware policy"
        }
        return verified(spki, expected)
    } catch (failure: Exception) {
        try {
            backend.destroy(alias)
        } catch (cleanup: Exception) {
            failure.addSuppressed(cleanup)
        }
        throw failure
    }
}

internal class AndroidHardwareKeyBackend(context: Context) : HardwareKeyBackend {
    private val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
    override val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    override fun aliases(): List<String> = store.aliases().toList()

    override fun contains(alias: String): Boolean = store.containsAlias(alias)

    @Suppress("DEPRECATION")
    override fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?): ByteArray {
        val parameters = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
        if (challenge != null) parameters.setAttestationChallenge(challenge)
        if (biometric) {
            parameters.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= 30) {
                parameters.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                parameters.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        return try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply {
                initialize(parameters.build())
            }.generateKeyPair().public.encoded
        } catch (failure: StrongBoxUnavailableException) {
            throw StrongBoxUnavailable(failure)
        }
    }

    @Suppress("DEPRECATION")
    override fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel?): Boolean {
        val key = privateKey(alias)
        check(key.encoded == null && key.format == null) { "Android Keystore key is exportable" }
        val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        check(info.origin == KeyProperties.ORIGIN_GENERATED && info.keySize == 256 &&
            info.purposes == KeyProperties.PURPOSE_SIGN) { "Unexpected Android Keystore key policy" }
        check(info.isUserAuthenticationRequired == biometric) { "Unexpected Android key authorization policy" }
        if (biometric) {
            check(info.isUserAuthenticationRequirementEnforcedBySecureHardware &&
                info.userAuthenticationValidityDurationSeconds in -1..0 &&
                (Build.VERSION.SDK_INT < 30 || info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG)) {
                "Hardware-backed per-use biometric authorization is unavailable"
            }
        }
        if (Build.VERSION.SDK_INT < 31) return info.isInsideSecureHardware
        val level = when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TRUSTED_ENVIRONMENT
            else -> return false
        }
        return expected == null || level == expected
    }

    override fun certificateChain(alias: String): List<ByteArray> =
        store.getCertificateChain(alias)?.map { it.encoded }.orEmpty()

    override fun publicKey(alias: String): ByteArray = requireNotNull(store.getCertificate(alias)).publicKey.encoded

    override fun signer(alias: String): Signature = Signature.getInstance("SHA256withECDSA").apply {
        initSign(privateKey(alias))
    }

    override fun destroy(alias: String) = store.deleteEntry(alias)

    private fun privateKey(alias: String): PrivateKey =
        checkNotNull(store.getKey(alias, null) as? PrivateKey) { "Android Keystore key unavailable" }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}
