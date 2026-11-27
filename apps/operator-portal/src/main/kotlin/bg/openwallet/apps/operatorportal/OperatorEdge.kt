package bg.openwallet.apps.operatorportal

import com.sun.net.httpserver.Headers
import java.net.InetAddress

internal val loopbackProxyCidrs = listOf("127.0.0.0/8", "::1/128")

internal data class OperatorIngress(val authority: String, val secure: Boolean, val clientAddress: InetAddress)

internal class OperatorEdge(trustedProxyCidrs: List<String>) {
    private val trustedProxies = trustedProxyCidrs.map(::Cidr)

    fun resolve(peer: InetAddress, directTls: Boolean, headers: Headers): OperatorIngress {
        val trusted = isTrusted(peer)
        val directHost = headers.single("Host") ?: throw OperatorRefusal("ROUTE_REFUSED", 404)
        if (!trusted) return OperatorIngress(directHost, directTls, peer)
        val authority = headers.single("X-Forwarded-Host") ?: directHost
        val protocol = headers.single("X-Forwarded-Proto") ?: if (directTls) "https" else "http"
        val hops = headers["X-Forwarded-For"].orEmpty().joinToString(",").takeIf { it.isNotEmpty() }
        val client = if (hops == null) peer else clientAddress(peer, hops)
        return OperatorIngress(authority, protocol == "https", client)
    }

    private fun isTrusted(address: InetAddress) = trustedProxies.any { it.contains(address) }

    // Only a trusted hop can supply information about its immediate predecessor.
    private fun clientAddress(peer: InetAddress, chain: String): InetAddress {
        var client = peer
        if (chain.length > 4_096) throw OperatorRefusal("ROUTE_REFUSED", 404)
        for (hop in chain.split(',').asReversed()) {
            if (!isTrusted(client)) break
            client = try { literal(hop.trim()) } catch (_: IllegalArgumentException) {
                throw OperatorRefusal("ROUTE_REFUSED", 404)
            }
        }
        return client
    }

    private class Cidr(value: String) {
        private val address: ByteArray
        private val prefix: Int

        init {
            val parts = value.split('/')
            require(parts.size == 2) { "Expected a proxy CIDR" }
            address = literal(parts[0]).address
            prefix = parts[1].toInt()
            require(prefix in 0..address.size * 8) { "Invalid proxy CIDR prefix" }
        }

        fun contains(candidate: InetAddress): Boolean {
            val bytes = candidate.address
            if (bytes.size != address.size) return false
            val whole = prefix / 8
            for (index in 0 until whole) if (address[index] != bytes[index]) return false
            val remainder = prefix % 8
            return remainder == 0 ||
                ((address[whole].toInt() xor bytes[whole].toInt()) and (0xff shl (8 - remainder))) == 0
        }
    }
}

private fun literal(value: String): InetAddress {
    require(value.isNotEmpty() && value.all { it in "0123456789abcdefABCDEF:." })
    return InetAddress.ofLiteral(value)
}

internal fun Headers.single(name: String): String? {
    val values = this[name] ?: return null
    if (values.size != 1) throw OperatorRefusal("ROUTE_REFUSED", 404)
    return values[0]
}
