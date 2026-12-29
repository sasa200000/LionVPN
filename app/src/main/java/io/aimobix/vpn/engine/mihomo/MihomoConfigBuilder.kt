package io.aimobix.vpn.engine.mihomo

import io.aimobix.vpn.engine.xray.XrayProfile
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Config builder for the official Mihomo (Clash.Meta) 1.19 Android ELF.
 *
 * Produces a Clash YAML profile with a loopback mixed listener for the hev
 * TUN bridge, plus a `select` proxy group so `mode: rule` has one MATCH
 * target. Pure JVM: no Android types, so every branch is host-testable.
 */
object MihomoConfigBuilder {

    const val MIXED_PORT = 20813
    /** Fallback local address when the profile carries none (Mihomo requires `ip`). */
    const val DEFAULT_WG_IPV4 = "172.16.0.2/32"
    const val PROXY_NAME = "LionVPN"
    const val NODE_NAME = "LionVPN-node"

    fun buildConfig(
        profile: XrayProfile,
        dnsServers: List<String>,
        blockAds: Boolean = false,
    ): String {
        val sb = StringBuilder()
        sb.append("mixed-port: ").append(MIXED_PORT).append('\n')
        sb.append("allow-lan: false\n")
        sb.append("bind-address: '127.0.0.1'\n")
        sb.append("mode: rule\n")
        sb.append("log-level: warning\n")
        sb.append("ipv6: true\n")
        sb.append("external-controller: 127.0.0.1:0\n")
        sb.append('\n')

        sb.append("dns:\n")
        sb.append("  enable: true\n")
        sb.append("  listen: 127.0.0.1:0\n")
        sb.append("  enhanced-mode: fake-ip\n")
        sb.append("  fake-ip-range: 198.18.0.0/16\n")
        sb.append("  nameserver:\n")
        val clean = dnsServers.map { it.trim() }.filter { it.isNotEmpty() }
        if (clean.isEmpty()) {
            sb.append("    - https://1.1.1.1/dns-query\n")
            sb.append("    - https://8.8.8.8/dns-query\n")
        } else {
            for (ep in clean) {
                val normalized = when {
                    ep.startsWith("https://") || ep.startsWith("http://") ||
                        ep.startsWith("tls://") || ep.startsWith("tcp://") ||
                        ep.startsWith("udp://") || ep.startsWith("quic://") -> ep
                    else -> "https://$ep/dns-query"
                }
                sb.append("    - '").append(yamlQuote(normalized)).append("'\n")
            }
        }
        sb.append("  default-nameserver:\n")
        sb.append("    - 1.1.1.1\n")
        sb.append("    - 8.8.8.8\n")
        sb.append('\n')

        sb.append("proxies:\n")
        sb.append("  - ").append(proxyBlock(profile)).append('\n')
        sb.append('\n')

        sb.append("proxy-groups:\n")
        sb.append("  - name: '").append(PROXY_NAME).append("'\n")
        sb.append("    type: select\n")
        sb.append("    proxies:\n")
        sb.append("      - '").append(NODE_NAME).append("'\n")
        sb.append('\n')

        sb.append("rules:\n")
        if (blockAds) {
            sb.append("  - DOMAIN-SUFFIX,doubleclick.net,REJECT\n")
            sb.append("  - DOMAIN-SUFFIX,googlesyndication.com,REJECT\n")
        }
        sb.append("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n")
        sb.append("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n")
        sb.append("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n")
        sb.append("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
        sb.append("  - MATCH,").append(PROXY_NAME).append('\n')
        return sb.toString()
    }

    /** Probe config: same shape, single profile, no ad rules. */
    fun buildProbeConfig(profile: XrayProfile): String = buildConfig(profile, listOf("1.1.1.1"), false)

    /** Clash proxy entry emitted as a YAML flow mapping (valid YAML, no quoting bugs). */
    internal fun proxyBlock(profile: XrayProfile): String {
        val type = when (profile.protocol.lowercase(Locale.US)) {
            "hy2", "hysteria2" -> "hysteria2"
            "ss", "shadowsocks" -> "ss"
            "socks" -> "socks5"
            "vless", "vmess", "trojan", "http" -> profile.protocol.lowercase(Locale.US)
            // Mihomo has a first-class wireguard proxy (verified with
            // `mihomo -t` on 1.19.36), so WG profiles no longer need a .conf
            // and no longer fail the connect with an exception.
            "wireguard" -> "wireguard"
            else -> throw IllegalArgumentException("Mihomo does not support protocol: ${profile.protocol}")
        }
        val o = JSONObject()
            .put("name", NODE_NAME)
            .put("type", type)
            .put("server", profile.server)
            .put("port", profile.serverPort)
        when (type) {
            "vless" -> {
                o.put("uuid", profile.password)
                if (profile.flow.isNotBlank()) o.put("flow", profile.flow)
            }
            "vmess" -> {
                o.put("uuid", profile.password)
                o.put("alterId", 0)
                o.put("cipher", profile.method.ifBlank { "auto" })
            }
            "trojan" -> o.put("password", profile.password)
            "wireguard" -> {
                val local = profile.localAddress.split(",")
                    .map { it.trim() }.filter { it.isNotEmpty() }
                val ipv4 = local.firstOrNull { !it.contains(":") }
                val ipv6 = local.firstOrNull { it.contains(":") }
                // `ip` is mandatory: without it Mihomo aborts with
                // "missing local address" and the profile can never connect.
                o.put("ip", ipv4 ?: DEFAULT_WG_IPV4)
                if (ipv6 != null) o.put("ipv6", ipv6)
                o.put("private-key", normalizeWgKey(profile.secretKey))
                o.put("public-key", normalizeWgKey(profile.publicKey))
                o.put("allowed-ips", JSONArray().put("0.0.0.0/0").put("::/0"))
                if (profile.mtu > 0) o.put("mtu", profile.mtu)
                if (profile.preSharedKey.isNotBlank()) {
                    o.put("pre-shared-key", normalizeWgKey(profile.preSharedKey))
                }
                val reserved = profile.reserved.split(",").mapNotNull { it.trim().toIntOrNull() }
                if (reserved.size == 3) o.put("reserved", JSONArray(reserved))
                o.put("udp", true)
            }
            "ss" -> {
                o.put("cipher", profile.method.ifBlank { "2022-blake3-aes-128-gcm" })
                o.put("password", profile.password)
                if (profile.obfsPassword.isNotBlank()) {
                    o.put("plugin", "obfs")
                    o.put("plugin-opts", JSONObject().put("mode", "tls").put("host", profile.host))
                }
            }
            "hysteria2" -> {
                o.put("password", profile.password)
                if (profile.obfsPassword.isNotBlank()) {
                    o.put("obfs", "salamander")
                    o.put("obfs-password", profile.obfsPassword)
                }
                if (profile.portHopping.isNotBlank()) o.put("ports", profile.portHopping)
            }
            "socks5" -> {
                if (profile.username.isNotBlank()) {
                    o.put("username", profile.username).put("password", profile.password)
                }
                o.put("udp", true)
            }
            "http" -> {
                if (profile.username.isNotBlank()) {
                    o.put("username", profile.username).put("password", profile.password)
                }
            }
        }
        val network = when (type) {
            "hysteria2", "socks5", "http", "wireguard" -> ""
            else -> when (profile.network.lowercase(Locale.US)) {
                "tcp", "raw", "" -> ""
                "h2" -> "h2"
                else -> profile.network.lowercase(Locale.US)
            }
        }
        if (network in setOf("ws", "h2", "grpc", "httpupgrade")) {
            o.put("network", network)
            when (network) {
                "ws" -> {
                    val wsOpts = JSONObject().put("path", profile.path.ifBlank { "/" })
                    if (profile.host.isNotBlank()) wsOpts.put("headers", JSONObject().put("Host", profile.host))
                    o.put("ws-opts", wsOpts)
                }
                "h2" -> {
                    val hosts = profile.host.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    o.put("h2-opts", JSONObject()
                        .put("host", JSONArray(hosts))
                        .put("path", profile.path.ifBlank { "/" }))
                }
                "grpc" -> o.put("grpc-opts", JSONObject()
                    .put("grpc-service-name", profile.serviceName.ifBlank { "TunService" }))
                "httpupgrade" -> o.put("httpupgrade-opts", JSONObject()
                    .put("host", profile.host)
                    .put("path", profile.path.ifBlank { "/" }))
            }
        }
        val security = profile.security.trim().lowercase(Locale.US)
        val tls = type in setOf("trojan", "hysteria2") || security == "tls" || security == "reality"
        // wireguard carries its own crypto; never wrap it in TLS.
        if (tls && type != "wireguard") {
            o.put("tls", true)
            val sni = profile.sn.ifBlank { profile.host }.ifBlank { null }
            if (sni != null) o.put("servername", sni)
            o.put("skip-cert-verify", profile.allowInsecure)
            val alpn = profile.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            if (alpn.isNotEmpty()) o.put("alpn", JSONArray(alpn))
            else if (type == "hysteria2") o.put("alpn", JSONArray().put("h3"))
            if (profile.fingerprint.isNotBlank()) o.put("client-fingerprint", profile.fingerprint)
            if (security == "reality" && profile.publicKey.isNotBlank()) {
                o.put("reality-opts", JSONObject()
                    .put("public-key", normalizeRealityKey(profile.publicKey))
                    .put("short-id", profile.shortId))
            }
        }
        return o.toString()
    }

    /**
     * REALITY public key: Mihomo decodes it with raw URL-safe base64, so a
     * padded or standard-alphabet key is rejected ("invalid REALITY public
     * key") and the proxy never initializes.
     */
    private fun normalizeRealityKey(key: String): String =
        key.trim().replace('+', '-').replace('/', '_').trimEnd('=')

    /**
     * WireGuard keys are the opposite: Mihomo decodes them with STANDARD
     * base64 INCLUDING padding ("decode private key: illegal base64 data" for
     * an unpadded key), and URL-safe characters are rejected too.
     */
    private fun normalizeWgKey(key: String): String {
        val cleaned = key.trim().replace('-', '+').replace('_', '/')
        return cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
    }

    private fun yamlQuote(value: String): String = value.replace("'", "''")
}
