package bg.openwallet.wallet.proximity

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import java.util.Date

/**
 * Admits the wallet's configured ISO/IEC 18013-5 reader (RP access) trust anchors. Only currently
 * valid, self-signed P-256 CA certificates with `keyCertSign` are admitted; anything else is
 * dropped. An empty result makes every proximity request fail closed (`READER_TRUST_UNCONFIGURED`).
 */
object ReaderTrustAnchors {
    private const val MAX_ROOTS = 64

    class TooManyRoots : IllegalArgumentException("At most $MAX_ROOTS reader trust anchors are allowed")

    fun admit(configured: String, now: Instant = Instant.now()): List<X509Certificate> {
        val entries = configured.lineSequence()
            .map { line -> line.filterNot(Char::isWhitespace) }
            .filter { it.isNotEmpty() && !it.startsWith("-----") }
            .toList()
        if (entries.size > MAX_ROOTS) throw TooManyRoots()
        return admitDer(entries.mapNotNull { runCatching { Base64.getDecoder().decode(it) }.getOrNull() }, now)
    }

    fun admitDer(roots: List<ByteArray>, now: Instant = Instant.now()): List<X509Certificate> {
        if (roots.size > MAX_ROOTS) throw TooManyRoots()
        val factory = CertificateFactory.getInstance("X.509")
        val at = Date.from(now)
        return roots.asSequence().mapNotNull { der ->
            runCatching {
                val cert = factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
                cert.checkValidity(at)
                require(cert.subjectX500Principal == cert.issuerX500Principal)
                cert.verify(cert.publicKey)
                require(cert.basicConstraints >= 0 && cert.keyUsage?.getOrNull(5) == true)
                val key = cert.publicKey as ECPublicKey
                require(key.params.curve.field.fieldSize == 256)
                cert
            }.getOrNull()
        }.distinct().toList()
    }
}
