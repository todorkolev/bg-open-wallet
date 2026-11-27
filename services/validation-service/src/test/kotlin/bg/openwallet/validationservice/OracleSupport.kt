package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonNull
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.zip.Deflater

internal data class OracleChain(
    val rootPair: KeyPair,
    val root: X509Certificate,
    val leafPair: KeyPair,
    val leaf: X509Certificate,
)

internal object Oracle {
    private val p256Order = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    private var serial = 100L

    fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.generateKeyPair()

    fun ed25519(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    fun chain(rootName: String = "oracle-root", leafName: String = "oracle-leaf", rootPathLen: Int = 0): OracleChain {
        val rootPair = p256()
        val root = certificate(rootName, rootName, rootPair, rootPair, rootPathLen)
        val leafPair = p256()
        val leaf = certificate(leafName, rootName, leafPair, rootPair, null, root)
        return OracleChain(rootPair, root, leafPair, leaf)
    }

    fun certificate(
        subject: String,
        issuer: String,
        subjectPair: KeyPair,
        issuerPair: KeyPair,
        pathLen: Int?,
        issuerCertificate: X509Certificate? = null,
        notBefore: Instant = NOW.minusSeconds(86_400),
        notAfter: Instant = NOW.plusSeconds(40L * 86_400),
        keyUsage: Int? = null,
        authorityKeyIdentifierPublicKey: PublicKey? = null,
        unknownCriticalOid: String? = null,
    ): X509Certificate {
        val subjectName = X500Name("CN=$subject")
        val issuerName = X500Name("CN=$issuer")
        val builder: X509v3CertificateBuilder = JcaX509v3CertificateBuilder(
            issuerName, BigInteger.valueOf(serial++), Date.from(notBefore), Date.from(notAfter),
            subjectName, subjectPair.public,
        )
        val extensions = JcaX509ExtensionUtils()
        builder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(subjectPair.public))
        builder.addExtension(Extension.authorityKeyIdentifier, false,
            if (authorityKeyIdentifierPublicKey != null) extensions.createAuthorityKeyIdentifier(authorityKeyIdentifierPublicKey)
            else if (issuerCertificate == null) extensions.createAuthorityKeyIdentifier(subjectPair.public)
            else extensions.createAuthorityKeyIdentifier(issuerCertificate))
        if (pathLen == null) {
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage ?: KeyUsage.digitalSignature))
        } else {
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(pathLen))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage ?: (KeyUsage.keyCertSign or KeyUsage.cRLSign)))
        }
        if (unknownCriticalOid != null) {
            builder.addExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier(unknownCriticalOid), true, byteArrayOf(1, 2, 3))
        }
        val holder = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerPair.private))
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    fun crl(
        issuer: X509Certificate,
        issuerPair: KeyPair,
        nextUpdate: Instant,
        revoked: List<BigInteger> = emptyList(),
        thisUpdate: Instant = NOW.minusSeconds(60),
        number: Long = 1,
        namespace: List<String>? = null,
    ): X509CRL {
        val builder = X509v2CRLBuilder(org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(issuer).subject,
            Date.from(thisUpdate)).setNextUpdate(Date.from(nextUpdate))
        revoked.forEach { builder.addCRLEntry(it, Date.from(NOW.minusSeconds(30)), 0) }
        builder.addExtension(Extension.cRLNumber, false,
            org.bouncycastle.asn1.x509.CRLNumber(BigInteger.valueOf(number)))
        namespace?.let { fields ->
            builder.addExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.55555.1.1"), false,
                org.bouncycastle.asn1.DERSequence(fields.map { org.bouncycastle.asn1.DERUTF8String(it) }.toTypedArray()))
        }
        val bytes = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerPair.private)).encoded
        return CertificateFactory.getInstance("X.509").generateCRL(bytes.inputStream()) as X509CRL
    }

    fun jws(header: Map<String, Any?>, payload: Map<String, Any?>, pair: KeyPair): ByteArray =
        jwsValues(obj(header), obj(payload), pair)

    fun jwsValues(header: JsonObject, payload: JsonObject, pair: KeyPair): ByteArray {
        val left = b64(CanonicalJson.bytes(header))
        val right = b64(CanonicalJson.bytes(payload))
        val input = "$left.$right".toByteArray(StandardCharsets.US_ASCII)
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(pair.private)
        signer.update(input)
        val signature = lowS(signer.sign())
        return "$left.$right.${b64(signature)}".toByteArray(StandardCharsets.US_ASCII)
    }

    fun obj(values: Map<String, Any?>): JsonObject = JsonObject(LinkedHashMap(values.mapValues { json(it.value) }))

    fun json(value: Any?): JsonValue = when (value) {
        null -> JsonNull
        is JsonValue -> value
        is String -> JsonString(value)
        is Int -> JsonInteger(value.toLong())
        is Long -> JsonInteger(value)
        is Boolean -> JsonBoolean(value)
        is Map<*, *> -> obj(value.entries.associate { (key, item) -> key as String to item })
        is Iterable<*> -> JsonArray(value.map(::json).toMutableList())
        else -> error("unsupported oracle JSON type ${value::class}")
    }

    fun jwk(pair: KeyPair): Map<String, Any?> {
        val key = pair.public as java.security.interfaces.ECPublicKey
        return mapOf("crv" to "P-256", "kty" to "EC", "x" to b64(fixed32(key.w.affineX)),
            "y" to b64(fixed32(key.w.affineY)))
    }

    fun x5c(vararg chain: X509Certificate): List<String> = chain.map { Base64.getEncoder().encodeToString(it.encoded) }

    fun statusList(bits: Int = 1, index: Int = 17, value: Int = 0): String {
        val packed = ByteArray(16_384 * bits / 8)
        val bit = index * bits
        packed[bit / 8] = (value shl (bit % 8)).toByte()
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, false)
        deflater.setInput(packed)
        deflater.finish()
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(512)
        while (!deflater.finished()) output.write(buffer, 0, deflater.deflate(buffer))
        deflater.end()
        return b64(output.toByteArray())
    }

    fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun sha(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun shaHex(bytes: ByteArray): String = sha(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun lowS(signature: ByteArray): ByteArray {
        require(signature.size == 64)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        if (s <= p256Order.shiftRight(1)) return signature
        return signature.copyOfRange(0, 32) + fixed32(p256Order.subtract(s))
    }

    fun fixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32 - raw.size) + raw
            else -> error("integer wider than P-256")
        }
    }

    fun mutateAscii(bytes: ByteArray, old: String, replacement: String): ByteArray {
        require(old.length == replacement.length)
        val text = bytes.toString(StandardCharsets.US_ASCII)
        val offset = text.indexOf(old)
        require(offset >= 0)
        return bytes.copyOf().also { replacement.toByteArray(StandardCharsets.US_ASCII).copyInto(it, offset) }
    }
}
