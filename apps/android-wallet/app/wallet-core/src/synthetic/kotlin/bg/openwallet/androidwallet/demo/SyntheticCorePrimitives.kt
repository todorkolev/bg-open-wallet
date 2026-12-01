package bg.openwallet.androidwallet.demo

import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.androidwallet.DerEncoding
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.HistoryProjection
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.SyntheticLeafOptions
import bg.openwallet.androidwallet.SyntheticLeafPurpose
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.security.PrivateKey
import java.security.PublicKey
import java.time.Instant

/** Android demo-only access to the shared core's wire encodings and synthetic CA. */
object SyntheticCorePrimitives {
    fun sign(key: PrivateKey, bytes: ByteArray): ByteArray = EcdsaP1363.sign(key, bytes)

    fun verify(key: PublicKey, bytes: ByteArray, signature: ByteArray): Boolean =
        EcdsaP1363.verify(key, bytes, signature)

    fun certificate(key: PublicKey, reader: Boolean, issuedAt: Instant = Instant.now()) = X509Certificates.issue(
        key,
        SyntheticLeafOptions(if (reader) SyntheticLeafPurpose.READER_AUTH else SyntheticLeafPurpose.DOCUMENT_SIGNING),
        issuedAt = issuedAt,
    )

    fun json(value: Any): ByteArray = WalletWireJson.json(value)
    fun decode(bytes: ByteArray): Any = WalletWireJson.decode(bytes)

    fun history(record: LocalHistoryRecord): ByteArray = HistoryProjection.canonicalBytes(record)

    fun csrInfo(spki: ByteArray): ByteArray = DerEncoding.sequence(
        DerEncoding.integer(BigInteger.ZERO), DerEncoding.sequence(), spki, DerEncoding.context(0, byteArrayOf()),
    )

    fun csr(info: ByteArray, signature: ByteArray): ByteArray = DerEncoding.sequence(
        info, DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID)),
        DerEncoding.bitString(signature),
    )
}
