package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.OsCsprng
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

internal const val MEMBERSHIP_TYPE = "urn:bg-open-wallet:synthetic:membership:1"

internal object DemoMigration {
    const val MAX_BYTES = 16_384
    private val magic = "BGOW-TS10-DEMO-v1".toByteArray(Charsets.US_ASCII)
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val TAG_BYTES = 16

    fun export(scope: Set<MigrationScope>, wallet: DemoWalletData, now: Long, passphrase: CharArray): ByteArray {
        requireFull(passphrase.size in 8..128, FullIssue.MIGRATION_UNREADABLE)
        val raw = json(buildMap {
            put("profile", FULL_PROFILE)
            put("version", 1)
            put("createdAt", now)
            put("scope", scope.map { it.name }.sorted())
            if (MigrationScope.METADATA in scope) put("metadata", mapOf("format" to "TS10_SELECTED_SCOPE"))
            if (MigrationScope.PREFERENCES in scope) put("preferences", mapOf("reminders" to wallet.full.migrationPreferences.reminders.toString()))
            if (MigrationScope.SELECTED_STATE in scope) put("documentTypes", (
                wallet.full.selectedState + wallet.credentials.map { it.kind.name }
            ).distinct().sorted())
        })
        val salt = OsCsprng.next(SALT_BYTES)
        val iv = OsCsprng.next(IV_BYTES)
        return try {
            magic + salt + iv + crypt(Cipher.ENCRYPT_MODE, salt, iv, passphrase, raw)
        } finally { raw.fill(0) }
    }

    fun preview(packet: ByteArray, passphrase: CharArray): MigrationPreview {
        val start = magic.size + SALT_BYTES + IV_BYTES
        requireFull(packet.size <= MAX_BYTES, FullIssue.MIGRATION_TOO_LARGE)
        requireFull(packet.size > start + TAG_BYTES && passphrase.size in 8..128, FullIssue.MIGRATION_UNREADABLE)
        requireFull(packet.copyOfRange(0, magic.size).contentEquals(magic), FullIssue.MIGRATION_UNSUPPORTED)
        val raw = validated(FullIssue.MIGRATION_UNREADABLE) {
            crypt(Cipher.DECRYPT_MODE, packet.copyOfRange(magic.size, magic.size + SALT_BYTES),
                packet.copyOfRange(magic.size + SALT_BYTES, start), passphrase, packet.copyOfRange(start, packet.size))
        }
        try {
            return validated(FullIssue.MIGRATION_UNSUPPORTED) {
                val fields = objectOf(raw)
                require(fields["profile"] == FULL_PROFILE && fields["version"] == 1L && (fields["createdAt"] as Long) > 0L)
                val items = fields["scope"] as List<*>
                val scope = items.map { MigrationScope.valueOf(it as String) }.toSet()
                require(scope.isNotEmpty() && scope.size == items.size)
                val expected = mutableSetOf("profile", "version", "createdAt", "scope")
                val preferences = if (MigrationScope.PREFERENCES in scope) {
                    expected += "preferences"
                    val values = fields["preferences"] as Map<*, *>
                    require(values.keys == setOf("reminders"))
                    MigrationPreferences((values["reminders"] as String).toBooleanStrict())
                } else null
                if (MigrationScope.METADATA in scope) {
                    expected += "metadata"
                    require(fields["metadata"] == mapOf("format" to "TS10_SELECTED_SCOPE"))
                }
                val types = if (MigrationScope.SELECTED_STATE in scope) {
                    expected += "documentTypes"
                    (fields["documentTypes"] as List<*>).map { CredentialKind.valueOf(it as String).name }
                } else emptyList()
                require(fields.keys == expected && types.distinct().size == types.size)
                MigrationPreview(reference(), scope, preferences, types)
            }
        } finally { raw.fill(0) }
    }

    private fun crypt(mode: Int, salt: ByteArray, iv: ByteArray, passphrase: CharArray, input: ByteArray): ByteArray {
        val spec = PBEKeySpec(passphrase, salt, 210_000, 256)
        val key = try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded }
        finally { spec.clearPassword() }
        return try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                updateAAD(magic)
                doFinal(input)
            }
        } finally { key.fill(0) }
    }
}
