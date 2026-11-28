package bg.openwallet.synthetic.wallet.net

import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.synthetic.wallet.SELF_CARE_ORIGIN
import bg.openwallet.synthetic.wallet.json
import java.io.IOException
import java.net.Proxy
import java.net.URI
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Enrollment sends bootstrap secrets only to the pinned Self-Care origin. */
internal class SelfCareEnrollmentTransport(spkiSha256: String) {
    private val tls by lazy {
        if (spkiSha256.isEmpty()) throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        val pin = Base64.getDecoder().decode(spkiSha256)
        require(pin.size == 32)
        val systemTrust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }.trustManagers.filterIsInstance<X509TrustManager>().single()
        val pinnedTrust = object : X509TrustManager by systemTrust {
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                systemTrust.checkServerTrusted(chain, authType)
                val presented = chain.firstOrNull() ?: throw CertificateException("Missing Self-Care certificate")
                val spki = MessageDigest.getInstance("SHA-256").digest(presented.publicKey.encoded)
                if (!MessageDigest.isEqual(pin, spki)) throw CertificateException("Self-Care SPKI pin mismatch")
            }
        }
        SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(pinnedTrust), null) }.socketFactory
    }

    suspend fun post(path: String, fields: Map<String, String>, headers: Map<String, String>): Map<String, Any> =
        withContext(Dispatchers.IO) {
            require(path == "/api/selfcare/enrollment/start" || path == "/api/selfcare/enrollment/complete")
            val connection = URI(SELF_CARE_ORIGIN + path).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
            val payload = json(fields)
            try {
                connection.sslSocketFactory = tls
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 4_000
                connection.readTimeout = 5_000
                connection.useCaches = false
                connection.requestMethod = "POST"
                connection.setRequestProperty("Accept", "application/json")
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setRequestProperty("Cache-Control", "no-store")
                connection.setRequestProperty("User-Agent", ProductionTransport.userAgent)
                headers.forEach(connection::setRequestProperty)
                connection.doOutput = true
                connection.setFixedLengthStreamingMode(payload.size)
                connection.outputStream.use { it.write(payload) }
                if (connection.responseCode != 200) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
                if (!"application/json".equals(connection.contentType?.substringBefore(';')?.trim(), ignoreCase = true)) {
                    throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                }
                val body = ByteArray(16_385)
                try {
                    connection.inputStream.use { input ->
                        val deadline = System.nanoTime() + 10_000_000_000L
                        var length = 0
                        while (length < body.size) {
                            val count = input.read(body, length, body.size - length)
                            if (System.nanoTime() > deadline) throw LiveRefusal(LiveIssue.UNREACHABLE)
                            if (count < 0) return@use decode(body.copyOf(length))
                            length += count
                        }
                        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                    }
                } finally {
                    body.fill(0)
                }
            } catch (_: SSLException) {
                throw LiveRefusal(LiveIssue.TLS_REJECTED)
            } catch (_: IOException) {
                throw LiveRefusal(LiveIssue.UNREACHABLE)
            } finally {
                payload.fill(0)
                connection.disconnect()
            }
        }

    private fun decode(body: ByteArray) = try {
        WalletWireJson.decodeResponseObject(body)
    } catch (_: RuntimeException) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    } finally {
        body.fill(0)
    }
}
