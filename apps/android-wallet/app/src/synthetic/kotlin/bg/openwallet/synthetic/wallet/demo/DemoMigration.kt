package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.publicKey
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.io.InputStream
import java.nio.CharBuffer
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant

internal const val MEMBERSHIP_TYPE = "urn:bg-open-wallet:synthetic:membership:1"

internal data class StoredMigrationItem(val result: MigrationImportedItem, val reissuance: MigrationCredentialInfo?)

internal class DemoMigration(
    private val catalogue: DemoCatalogue,
    private val clock: Clock,
    private val wallet: () -> DemoWalletData,
    private val commit: (DemoWalletData, List<LocalHistoryRecord>) -> Unit,
) {
    fun documents(): List<MigrationDocument> = wallet().credentials.map { credential ->
        val projected = credential.project()
        MigrationDocument(
            projected.id,
            projected.kind,
            DemoMigrationIssuer.canTransfer(credential),
            issuerLabel = projected.issuer.takeIf { projected.kind == CredentialKind.MEMBERSHIP },
        )
    }

    fun export(
        choices: Map<String, MigrationChoice>,
        passphrase: CharArray,
    ): MigrationPacket = withCore { core ->
        val selected = wallet().credentials.mapNotNull { credential ->
            val choice = choices[credential.project().id] ?: return@mapNotNull null
            val compact = (credential as? StoredCredential.Membership)?.attestations?.singleOrNull()
            val transferable = DemoMigrationIssuer.canTransfer(credential)
            val bytes = compact?.toByteArray(Charsets.US_ASCII).takeIf { choice == MigrationChoice.FULL_TRANSFER }
            MigrationExportItem(info(credential), deviceBound = !transferable, choice = choice, credential = bytes) to bytes
        }
        try {
            requireFull(selected.isNotEmpty() && selected.size == choices.size, FullIssue.REAUTH_REQUIRED)
            val result = core.export(reference(), selected.map { it.first }, passwordBytes(passphrase)) { true }
            MigrationPacket(result.encryptedBytes(), result.ownerLock)
        } finally {
            selected.forEach { it.second?.fill(0) }
        }
    }

    fun import(input: InputStream, ownerLock: MigrationOwnerLock, passphrase: CharArray): MigrationImportResult =
        withCore { core -> core.import(reference(), input, ownerLock, passwordBytes(passphrase)) }

    private fun info(credential: StoredCredential): MigrationCredentialInfo = when (credential) {
        is StoredCredential.Membership -> DemoMigrationIssuer.info(credential.issuer)
        is StoredCredential.Pid -> MigrationCredentialInfo(
            PID_MDOC_TYPE, "mso_mdoc", listOf(MigrationIssuerIdentifier("synthetic", "pid")),
            "PIDProvider", credential.project().issuer, "https://pid.bg-open-wallet.test",
        )
        is StoredCredential.Age -> MigrationCredentialInfo(
            AGE_TYPE, "mso_mdoc", listOf(MigrationIssuerIdentifier("synthetic", "age")),
            "NonQEAAProvider", credential.project().issuer, "https://attest.bg-open-wallet.test",
        )
        is StoredCredential.Mdl -> MigrationCredentialInfo(
            MDL_DOC_TYPE, "mso_mdoc", listOf(MigrationIssuerIdentifier("synthetic", "mdl")),
            "QEAAProvider", credential.project().issuer, MDL_AUTHORITY,
        )
        is StoredCredential.Ehic -> MigrationCredentialInfo(
            EHIC_TYPE, "dc+sd-jwt", listOf(MigrationIssuerIdentifier("synthetic", "ehic")),
            "QEAAProvider", credential.project().issuer, EHIC_AUTHORITY,
        )
    }

    private fun <T> withCore(operation: (Ts10Migration) -> T): T {
        catalogue.refresh()
        val history = LocalHistoryStore(MinimumRetentionPolicy.Unknown)
        val destination = object : MigrationDestination {
            override fun record(
                migrationDigest: String, item: MigrationImportedItem, reissuance: MigrationCredentialInfo?, verifiedCredential: ByteArray?,
            ): MigrationImportedItem {
                val key = "$migrationDigest:${item.position}"
                val state = wallet()
                val prior = state.full.migrationItems[key]
                if (prior?.result?.disposition == MigrationDisposition.SUCCESS) return prior.result
                val membership = verifiedCredential?.let { DemoMigrationIssuer.installedCredential(it, clock.instant().epochSecond) }
                val credentials = if (membership == null) state.credentials else {
                    val existing = state.credentials.filterIsInstance<StoredCredential.Membership>()
                        .singleOrNull { it.issuer == membership.issuer }
                    check(existing == null || existing.attestations.containsAll(membership.attestations))
                    if (existing == null) state.credentials + membership else state.credentials
                }
                commit(state.copy(credentials = credentials, full = state.full.copy(
                    migrationItems = state.full.migrationItems + (key to StoredMigrationItem(item, reissuance)),
                )), emptyList())
                return item
            }
        }
        try {
            return operation(Ts10Migration(catalogue.admission, DemoMigrationIssuer, destination, history, clock))
        } finally {
            val records = history.records()
            if (records.isNotEmpty()) commit(wallet(), records)
        }
    }

    private fun passwordBytes(passphrase: CharArray): ByteArray {
        requireFull(passphrase.size in 8..128, FullIssue.MIGRATION_UNREADABLE)
        val buffer = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(passphrase))
        return try {
            ByteArray(buffer.remaining()).also(buffer::get)
        } finally {
            if (buffer.hasArray()) buffer.array().fill(0)
        }
    }
}

/** Published synthetic fixture key. It is independent of the destination wallet and never used in Live mode. */
internal object DemoMigrationIssuer : MigrationTrustView {
    private const val TRANSFER_TYPE = "SyntheticMembershipCredential"
    private val signingKey by lazy { privateKey(unb64(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFDy8iYuqRi-xZEXoVTe0lvMNBsG35RCBDbJU7gbxBV6hRANCAAR4AqTjFsSVNqtmWds1yspKDHdBMVE9FUIUlrcHl9uUAR9rsdrV17nyypRAabmJSQP35kRQ9r3pDhi1xaZBvEs1",
    )) }
    val verificationKey by lazy { publicKey(unb64(
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeAKk4xbElTarZlnbNcrKSgx3QTFRPRVCFJa3B5fblAEfa7Ha1de58sqUQGm5iUkD9-ZEUPa96Q4YtcWmQbxLNQ",
    )) as ECPublicKey }

    val keyId by lazy { "membership-credential-signer.${b64(sha(verificationKey.encoded))}" }

    private val issuers = DemoIssuer.entries.map(DemoIssuer::descriptor).filter { it.country == "BG" }
    private fun url(issuer: FullIssuer) = "https://${issuer.authority}/${issuer.id}"

    fun info(issuer: FullIssuer) = MigrationCredentialInfo(
        TRANSFER_TYPE, "jwt_vc_json", listOf(MigrationIssuerIdentifier("synthetic", issuer.id)),
        "NonQEAAProvider", issuer.issuerName, url(issuer),
    )

    fun issue(issuer: FullIssuer, expires: Long) = jws(
        mapOf("alg" to "ES256", "typ" to "JWT", "kid" to keyId),
        mapOf("iss" to url(issuer), "jti" to reference(), "exp" to expires, "vc" to mapOf(
            "type" to listOf("VerifiableCredential", TRANSFER_TYPE), "credentialSubject" to mapOf("member" to true),
        )), signingKey,
    )

    fun canTransfer(credential: StoredCredential): Boolean =
        credential is StoredCredential.Membership && credential.attestations.size == 1 &&
            credential.issuerSpki.contentEquals(verificationKey.encoded)

    data class MembershipClaim(val expiry: Long, val id: String, val active: Boolean)

    fun project(issuer: FullIssuer, claims: Map<String, Any>): MembershipClaim {
        require(claims["iss"] == url(issuer))
        val subject = (claims["vc"] as Map<*, *>)["credentialSubject"] as Map<*, *>
        return MembershipClaim(claims.getValue("exp") as Long, claims.getValue("jti") as String, subject["member"] as Boolean)
    }

    fun installedCredential(bytes: ByteArray, receivedAt: Long): StoredCredential.Membership {
        val compact = bytes.toString(Charsets.US_ASCII)
        // Ts10Migration already verified the exact credential. This reads its issuer for local routing.
        val issuerUrl = objectOf(unb64(compact.split('.')[1]))["iss"]
        val issuer = issuers.single { url(it) == issuerUrl }
        return StoredCredential.Membership(issuer, verificationKey.encoded, listOf(compact), receivedAt).also { it.project() }
    }

    override fun issuer(issuer: String, keyId: String): MigrationIssuerTrust {
        val provider = issuers.singleOrNull { url(it) == issuer }
        if (keyId != this.keyId || provider == null) return MigrationIssuerTrust.Unauthorized
        return MigrationIssuerTrust.Authorized(verificationKey, info(provider))
    }

    // Catalogue admission and the core verify issuer authorization, signature and expiry before this fixture status view.
    override fun status(issuer: String, credentialId: String, now: Instant) = MigrationCredentialStatus.VALID
}
