package io.aimobix.vpn.engine.singbox

import io.aimobix.vpn.engine.xray.XrayProfile
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Config builder for the official sing-box 1.14 Android ELF.
 *
 * Shapes verified against the v1.14.11 docs:
 *  - `mixed` inbound (loopback SOCKS5/HTTP) for the hev TUN bridge;
 *  - `vless` / `vmess` / `trojan` / `shadowsocks` / `hysteria2` outbounds;
 *  - WireGuard is an `endpoint` (the `outbounds` shape was removed in 1.13);
 *  - `dns` with fake-ip + a `route` sending private IPs direct.
 *
 * Pure JVM: no Android types, so every branch is host-unit-testable.
 */
object SingBoxConfigBuilder {

    const val MIXED_PORT = 20812
    const val PROXY_TAG = "proxy"
    const val DIRECT_TAG = "direct"
    const val DNS_TAG = "dns"
    const val WG_TAG = "wg-ep"
    const val ULA_ADDRESS = "fd00:dead:beef::1/128"

    fun buildConfig(
        profile: XrayProfile,
        dnsServers: List<String>,
        blockAds: Boolean = false,
    ): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "warn").put("timestamp", false))
        root.put("dns", dns(dnsServers))

        root.put("inbounds", JSONArray().put(
            JSONObject()
                .put("type", "mixed")
                .put("tag", "mixed-in")
                .put("listen", "127.0.0.1")
                .put("listen_port", MIXED_PORT)
                .put("set_system_proxy", false),
        ))

        val wireguard = profile.protocol.equals("wireguard", ignoreCase = true)
        if (wireguard) {
            root.put("endpoints", JSONArray().put(wireguardEndpoint(profile)))
            root.put("outbounds", JSONArray().put(
                JSONObject()
                    .put("type", "selector")
                    .put("tag", PROXY_TAG)
                    .put("outbounds", JSONArray().put(WG_TAG).put(DIRECT_TAG)),
            ).put(JSONObject().put("type", "direct").put("tag", DIRECT_TAG))
                .put(JSONObject().put("type", "dns").put("tag", DNS_TAG)))
        } else {
            root.put("outbounds", JSONArray()
                .put(outboundOf(profile))
                .put(JSONObject().put("type", "direct").put("tag", DIRECT_TAG))
                .put(JSONObject().put("type", "dns").put("tag", DNS_TAG)))
        }

        val rules = JSONArray()
        rules.put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
        rules.put(JSONObject()
            .put("ip_is_private", true)
            .put("action", "route")
            .put("outbound", DIRECT_TAG))
        if (blockAds) {
            rules.put(JSONObject()
                .put("domain_suffix", JSONArray().put("doubleclick.net").put("googlesyndication.com"))
                .put("action", "reject"))
        }
        root.put("route", JSONObject()
            .put("auto_detect_interface", true)
            .put("final", PROXY_TAG)
            .put("rules", rules))
        return root.toString(2)
    }

    /** Probe config: same shape, single profile, no ad rules. */
    fun buildProbeConfig(profile: XrayProfile): String = buildConfig(profile, listOf("1.1.1.1"), false)

    private fun dns(dnsServers: List<String>): JSONObject {
        val servers = JSONArray()
        val clean = dnsServers.map { it.trim() }.filter { it.isNotEmpty() }
        if (clean.isEmpty()) {
            servers.put(JSONObject().put("tag", "remote").put("address", "tls://1.1.1.1"))
        } else {
            clean.forEachIndexed { i, ep ->
                servers.put(JSONObject().put("tag", "remote-$i").put("address", normalizeDns(ep)))
            }
        }
        val finalTag = if (clean.isEmpty()) "remote" else "remote-0"
        return JSONObject()
            .put("servers", servers)
            .put("final", finalTag)
            .put("fakeip", JSONObject()
                .put("enabled", true)
                .put("inet4_range", "198.18.0.0/15")
                .put("inet6_range", "fd00:fe80::/18"))
    }

    private fun normalizeDns(ep: String): String = when {
        ep.startsWith("https://") || ep.startsWith("http://") ||
            ep.startsWith("tls://") || ep.startsWith("tcp://") ||
            ep.startsWith("udp://") || ep.startsWith("quic://") -> ep
        else -> "tls://$ep"
    }

    fun outboundOf(profile: XrayProfile): JSONObject {
        val type = when (profile.protocol.lowercase(Locale.US)) {
            "hy2" -> "hysteria2"
            "ss" -> "shadowsocks"
            else -> profile.protocol.lowercase(Locale.US)
        }
        val out = JSONObject().put("type", type).put("tag", PROXY_TAG)
        when (type) {
            "vless" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                out.put("uuid", profile.password)
                if (profile.flow.isNotBlank()) out.put("flow", profile.flow)
            }
            "vmess" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                out.put("uuid", profile.password)
                out.put("security", profile.method.ifBlank { "auto" })
                out.put("alter_id", 0)
            }
            "trojan" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                out.put("password", profile.password)
            }
            "shadowsocks" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                out.put("method", profile.method.ifBlank { "2022-blake3-aes-128-gcm" })
                out.put("password", profile.password)
                if (profile.obfsPassword.isNotBlank()) {
                    out.put("plugin", "obfs-local")
                    out.put("plugin_opts", "obfs=tls;obfs-host=${profile.host}")
                }
            }
            "hysteria2" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                out.put("password", profile.password)
                if (profile.obfsPassword.isNotBlank()) {
                    out.put("obfs", JSONObject()
                        .put("type", "salamander")
                        .put("password", profile.obfsPassword))
                }
                if (profile.bandwidthUp.isNotBlank()) out.put("up_mbps", parseMbps(profile.bandwidthUp))
                if (profile.bandwidthDown.isNotBlank()) out.put("down_mbps", parseMbps(profile.bandwidthDown))
                if (profile.portHopping.isNotBlank()) {
                    out.put("server_ports", JSONArray(
                        profile.portHopping.split(",").map { it.trim() }.filter { it.isNotEmpty() },
                    ))
                    out.put("hop_interval", "${profile.portHoppingInterval.toIntOrNull() ?: 30}s")
                }
            }
            "socks" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                if (profile.username.isNotBlank()) {
                    out.put("username", profile.username).put("password", profile.password)
                }
            }
            "http" -> {
                out.put("server", profile.server).put("server_port", profile.serverPort)
                if (profile.username.isNotBlank()) {
                    out.put("username", profile.username).put("password", profile.password)
                }
            }
            else -> throw IllegalArgumentException("sing-box does not support protocol: ${profile.protocol}")
        }
        if (type != "socks" && type != "http") {
            transportOf(profile)?.let { out.put("transport", it) }
            tlsOf(profile)?.let { out.put("tls", it) }
        }
        return out
    }

    /** sing-box >=1.12 endpoint shape for WireGuard. */
    fun wireguardEndpoint(profile: XrayProfile, tag: String = WG_TAG): JSONObject {
        val addresses = profile.localAddress
            .split(",").map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
        if (addresses.none { it.contains(":") }) addresses.add(ULA_ADDRESS)
        val peer = JSONObject()
            .put("address", profile.server)
            .put("port", profile.serverPort)
            .put("public_key", normalizeBase64(profile.publicKey))
            .put("allowed_ips", JSONArray().put("0.0.0.0/0"))
        if (profile.preSharedKey.isNotBlank()) {
            peer.put("pre_shared_key", normalizeBase64(profile.preSharedKey))
        }
        val reserved = profile.reserved.split(",").mapNotNull { it.trim().toIntOrNull() }
        if (reserved.size == 3) peer.put("reserved", JSONArray(reserved))
        return JSONObject()
            .put("type", "wireguard")
            .put("tag", tag)
            .put("mtu", if (profile.mtu > 0) profile.mtu else 1408)
            .put("address", JSONArray(addresses))
            .put("private_key", normalizeBase64(profile.secretKey))
            .put("peers", JSONArray().put(peer))
    }

    /** URL-safe base64 (common in WG keys) is rejected by sing-box; normalize it. */
    fun normalizeBase64(key: String): String {
        val cleaned = key.trim().replace('-', '+').replace('_', '/')
        return cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
    }

    private fun parseMbps(raw: String): Int {
        val num = raw.trim().lowercase(Locale.US)
            .removeSuffix("mbps").removeSuffix("m").trim()
        return (num.toDoubleOrNull() ?: 0.0).toInt().coerceIn(1, 100_000)
    }

    private fun transportOf(profile: XrayProfile): JSONObject? {
        val proto = profile.protocol.lowercase(Locale.US)
        if (proto == "hysteria2" || proto == "hy2") return null
        return when (profile.network.lowercase(Locale.US)) {
            "", "tcp", "raw" -> null
            "ws" -> {
                val headers = JSONObject()
                if (profile.host.isNotBlank()) headers.put("Host", profile.host)
                JSONObject().put("type", "ws")
                    .put("path", profile.path.ifBlank { "/" })
                    .put("headers", headers)
                    .put("max_early_data", 2048)
                    .put("early_data_header_name", "Sec-WebSocket-Protocol")
            }
            "h2", "http" -> {
                val hosts = profile.host.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                JSONObject().put("type", "http")
                    .put("host", JSONArray(hosts))
                    .put("path", profile.path.ifBlank { "/" })
            }
            "grpc" -> JSONObject().put("type", "grpc")
                .put("service_name", profile.serviceName.ifBlank { "TunService" })
            "httpupgrade" -> JSONObject().put("type", "httpupgrade")
                .put("host", profile.host)
                .put("path", profile.path.ifBlank { "/" })
            else -> null
        }
    }

    private fun tlsOf(profile: XrayProfile): JSONObject? {
        val proto = profile.protocol.lowercase(Locale.US)
        val security = profile.security.trim().lowercase(Locale.US)
        val serverName = profile.sn.ifBlank { profile.host }.ifBlank { null }
        val alpn = profile.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        if (proto == "hysteria2" || proto == "hy2") {
            if (serverName == null && !profile.allowInsecure) return null
            val tls = JSONObject().put("enabled", true).put("insecure", profile.allowInsecure)
            if (serverName != null) tls.put("server_name", serverName)
            tls.put("alpn", JSONArray(if (alpn.isEmpty()) listOf("h3") else alpn))
            return tls
        }
        if (security != "tls" && security != "reality") return null
        val tls = JSONObject()
            .put("enabled", true)
            .put("insecure", profile.allowInsecure)
            .put("utls", JSONObject()
                .put("enabled", true)
                .put("fingerprint", profile.fingerprint.ifBlank { "chrome" }))
        if (serverName != null) tls.put("server_name", serverName)
        if (alpn.isNotEmpty()) tls.put("alpn", JSONArray(alpn))
        if (security == "reality") {
            val reality = JSONObject().put("enabled", true)
            if (profile.publicKey.isNotBlank()) reality.put("public_key", normalizeBase64(profile.publicKey))
            if (profile.shortId.isNotBlank()) reality.put("short_id", profile.shortId)
            tls.put("reality", reality)
        }
        return tls
    }
}
