package io.aimobix.vpn.engine.tor

import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

/** Validated bridge lines only. This parser never supplies transport executables. */
internal object TorBridgeLines {
    private const val MAX_LINES = 100
    private const val MAX_LINE_LENGTH = 2048
    private val transports = setOf("obfs4", "snowflake", "webtunnel", "meek_lite", "dnstt")
    private val fingerprint = Regex("^[0-9A-Fa-f]{40}$")
    private val parameter = Regex("^[A-Za-z][A-Za-z0-9_-]{0,63}=[A-Za-z0-9._~:/+=,@%?&\\[\\]-]{1,1024}$")

    data class Bridge(val transport: String?, val torrc: String)

    /** Throws on malformed input; never accepts additional torrc directives. */
    fun parse(text: String): List<Bridge> {
        require(text.length <= MAX_LINES * MAX_LINE_LENGTH) { "Bridge input too long" }
        val result = LinkedHashMap<String, Bridge>()
        // Bridge files commonly use Windows CRLF. Bare CR remains invalid so it
        // cannot act as an injected torrc line separator on another platform.
        val normalized = text.replace("\r\n", "\n")
        require('\r' !in normalized) { "Bare carriage return in bridge input" }
        for ((index, raw) in normalized.lineSequence().withIndex()) {
            require(raw.length <= MAX_LINE_LENGTH && raw.all { it.code in 32..126 || it == '\t' }) {
                "Invalid bridge on line ${index + 1}"
            }
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            val parts = line.split(Regex("[ \\t]+"))
            val tokens = if (parts.first().equals("Bridge", ignoreCase = true)) parts.drop(1) else parts
            require(tokens.isNotEmpty()) { "Missing bridge on line ${index + 1}" }
            val name = tokens.first().lowercase(Locale.US)
            val transport = name.takeIf { it in transports }
            val addressIndex = if (transport == null) 0 else 1
            require(tokens.size > addressIndex && validEndpoint(tokens[addressIndex])) {
                "Invalid bridge endpoint on line ${index + 1}"
            }
            val remainder = tokens.drop(addressIndex + 1)
            val hasFingerprint = remainder.firstOrNull()?.matches(fingerprint) == true
            if (transport == "obfs4") require(hasFingerprint) { "Missing bridge fingerprint on line ${index + 1}" }
            val params = if (hasFingerprint) remainder.drop(1) else remainder
            require(params.all { it.matches(parameter) }) { "Invalid bridge options on line ${index + 1}" }
            val canonical = buildList {
                if (transport != null) add(transport)
                add(ipv4PlaceholderEndpoint(tokens[addressIndex], remainder.joinToString(" ")))
                if (hasFingerprint) add(remainder.first().uppercase(Locale.US))
                addAll(params)
            }.joinToString(" ")
            result.putIfAbsent(canonical, Bridge(transport, "Bridge $canonical"))
            require(result.size <= MAX_LINES) { "Too many bridge lines" }
        }
        return result.values.toList()
    }

    /**
     * WebTunnel bridge lines carry an RFC 3849 documentation IPv6 (`2001:db8::/32`)
     * in the IP field with the real endpoint only inside `url=`. Tor still prefers
     * dialing that placeholder and stalls at bootstrap on IPv4-only devices, so
     * rewrite ONLY the documentation host to a DISTINCT TEST-NET-1 IPv4
     * (`192.0.2.x`, hash-derived from the full endpoint, port kept). Mapping every
     * bridge onto one shared address would make Tor collapse them into a single
     * bridge ("conflict with the already registered bridge"). Recipe ported from
     * MooshVpn's WebTunnelBridge.ipv4PlaceholderLine (hash *31, octet in 1..254).
     * Lines already carrying an IPv4 address are returned unchanged.
     */
    internal fun ipv4PlaceholderEndpoint(endpoint: String, seedExtra: String = ""): String {
        if (!endpoint.startsWith('[')) return endpoint
        val end = endpoint.indexOf(']')
        if (end < 2) return endpoint
        val host = endpoint.substring(1, end)
        if (!isDocumentationIpv6(host)) return endpoint
        val port = endpoint.substring(end + 2).removePrefix(":")
        // Seed includes any caller-supplied line material (e.g. fingerprint)
        // so distinct bridges virtually never share one TEST-NET address.
        return "${documentationIpv4(endpoint + seedExtra)}:$port"
    }

    internal fun isDocumentationIpv6(host: String): Boolean {
        val lower = host.lowercase(Locale.US)
        return lower.startsWith("2001:db8:") || lower == "2001:db8::" || lower.startsWith("2001:db8::")
    }

    internal fun documentationIpv4(seed: String): String {
        var hash = 0
        seed.lowercase(Locale.US).forEach { hash = hash * 31 + it.code }
        val octet = (hash.and(0x7fffffff) % 254) + 1
        return "192.0.2.$octet"
    }

    private fun validEndpoint(value: String): Boolean {
        val host: String
        val port: String
        if (value.startsWith('[')) {
            val end = value.indexOf(']')
            if (end < 2 || end + 1 >= value.length || value[end + 1] != ':') return false
            host = value.substring(1, end)
            port = value.substring(end + 2)
            if (':' !in host || host.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' && it != ':' && it != '.' }) return false
            if (runCatching { InetAddress.getByName(host) }.getOrNull() !is Inet6Address) return false
        } else {
            val separator = value.lastIndexOf(':')
            if (separator <= 0) return false
            host = value.substring(0, separator)
            port = value.substring(separator + 1)
            val octets = host.split('.')
            if (octets.size != 4 || octets.any { it.isEmpty() || it.length > 3 || it.any { c -> c !in '0'..'9' } || (it.toIntOrNull() ?: 256) > 255 }) return false
        }
        return port.isNotEmpty() && port.length <= 5 && port.all { it in '0'..'9' } && (port.toIntOrNull() ?: 0) in 1..65535
    }
}
