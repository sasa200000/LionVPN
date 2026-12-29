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
    /** IP-literal bootstrap server used to resolve domain-addressed DNS servers. */
    const val BOOTSTRAP_TAG = "bootstrap"
    const val BOOTSTRAP_SERVER = "1.1.1.1"

    private fun isIpLiteral(host: String): Boolean {
        val h = host.trim().removePrefix("[").removeSuffix("]")
        if (h.isEmpty()) return false
        if (h.contains(':')) return h.length <= 45 && h.split("::").size <= 2
        val parts = h.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } && p.toInt() <= 255 }
    }
    const val WG_TAG = "wg-ep"
    const val ULA_ADDRESS = "fd00:dead:beef::1/128"

    fun buildConfig(
        profile: XrayProfile,
        dnsServers: List<String>,
        blockAds: Boolean = false,
    ): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "warn").put("timestamp", false))
        val (dnsObj, resolverTag) = dnsSection(dnsServers)
        root.put("dns", dnsObj)

        root.put("inbounds", JSONArray().put(
            JSONObject()
                .put("type", "mixed")
                .put("tag", "mixed-in")
                .put("listen", "127.0.0.1")
                .put("listen_port", MIXED_PORT)
                .put("set_system_proxy", false),
        ))

        // No `dns` outbound anywhere: sing-box removed that outbound type in
        // 1.13.0, and a config containing one is rejected at decode time - the
        // listener never binds, so the SOCKS readiness poll always times out and
        // every connect fails. DNS is served by the `dns` section plus the
        // hijack-dns route rule instead.
        val wireguard = profile.protocol.equals("wireguard", ignoreCase = true)
        if (wireguard) {
            root.put("endpoints", JSONArray().put(wireguardEndpoint(profile)))
            root.put("outbounds", JSONArray().put(
                JSONObject()
                    .put("type", "selector")
                    .put("tag", PROXY_TAG)
                    .put("outbounds", JSONArray().put(WG_TAG).put(DIRECT_TAG)),
            ).put(JSONObject().put("type", "direct").put("tag", DIRECT_TAG)))
        } else {
            root.put("outbounds", JSONArray()
                .put(outboundOf(profile))
                .put(JSONObject().put("type", "direct").put("tag", DIRECT_TAG)))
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
            // sing-box 1.14 refuses to start without a default domain resolver:
            // every outbound that dials a hostname needs one, and without it the
            // config is rejected (listener never binds -> connect always times
            // out). remote-0 answers over plain DoT/UDP, so resolving the proxy
            // server's own hostname never loops through the proxy.
            .put("default_domain_resolver", resolverTag)
            .put("final", PROXY_TAG)
            .put("rules", rules))
        return root.toString(2)
    }

    /** Probe config: same shape, single profile, no ad rules. */
    fun buildProbeConfig(profile: XrayProfile): String = buildConfig(profile, listOf("1.1.1.1"), false)

    private fun dnsSection(dnsServers: List<String>): Pair<JSONObject, String> {
        val clean = dnsServers.map { it.trim() }.filter { it.isNotEmpty() }
        val entries = ArrayList<JSONObject>()
        if (clean.isEmpty()) {
            entries.add(dnsServerEntry(DNS_TAG, "tls://1.1.1.1"))
        } else {
            // First server carries DNS_TAG so route.default_domain_resolver can
            // point at it; the rest keep the remote-N tags used by `final`.
            clean.forEachIndexed { i, ep ->
                entries.add(dnsServerEntry(if (i == 0) DNS_TAG else "remote-$i", ep))
            }
        }
        // sing-box cannot resolve the hostname of a DNS server unless some OTHER
        // server addressed by IP is available to do it. A DoT/DoH preset is a
        // domain (tls://one.one.one.one:853), so on its own the core refuses to
        // start ("missing domain resolver for domain server address") and the
        // SOCKS listener never binds -> every connect times out. Bootstrap an
        // IP-literal server when the user's endpoints are all domain-based.
        val ipTag = entries.firstOrNull { isIpLiteral(it.optString("server")) }
            ?.optString("tag")
        val resolverTag = ipTag ?: BOOTSTRAP_TAG.also {
            entries.add(0, JSONObject()
                .put("type", "udp")
                .put("tag", BOOTSTRAP_TAG)
                .put("server", BOOTSTRAP_SERVER)
                .put("server_port", 53))
        }
        for (entry in entries) {
            if (entry.optString("tag") != resolverTag &&
                !isIpLiteral(entry.optString("server"))
            ) {
                entry.put("domain_resolver", resolverTag)
            }
        }
        val servers = JSONArray()
        for (entry in entries) servers.put(entry)
        val finalTag = DNS_TAG
        // New DNS server objects only: the legacy `servers[].address` string form
        // (and the legacy `fakeip` block) were removed in sing-box 1.14.0, and a
        // config containing them is rejected at decode time - the listener never
        // binds, so the SOCKS readiness poll times out and every connect fails.
        // The hev TUN bridge already owns fake-ip mapping (mapdns 198.18.0.0/15)
        // for this engine, so no fake-ip server is needed here.
        return JSONObject()
            .put("servers", servers)
            .put("final", finalTag) to resolverTag
    }

    /** One sing-box >=1.14 DNS server object, parsed from a URL-ish endpoint. */
    internal fun dnsServerEntry(tag: String, endpoint: String): JSONObject {
        val ep = endpoint.trim()
        val withoutScheme = ep.substringAfter("://", ep)
        val hostPort = withoutScheme.substringBefore('/')
        val host = hostPort.substringBefore(':')
        val port = hostPort.substringAfter(':', "").toIntOrNull()
        val path = "/" + withoutScheme.substringAfter('/', "").trim('/').let {
            if (it.isEmpty()) "dns-query" else it.trimStart('/')
        }
        return when {
            ep.startsWith("https://") || ep.startsWith("http://") -> JSONObject()
                .put("type", "https")
                .put("tag", tag)
                .put("server", host)
                .put("server_port", port ?: 443)
                .put("path", path)
                .put("tls", JSONObject().put("enabled", true).put("server_name", tlsServerName(host)))
            ep.startsWith("tls://") -> JSONObject()
                .put("type", "tls")
                .put("tag", tag)
                .put("server", host)
                .put("server_port", port ?: 853)
            ep.startsWith("tcp://") -> JSONObject()
                .put("type", "tcp")
                .put("tag", tag)
                .put("server", host)
                .put("server_port", port ?: 53)
            ep.startsWith("quic://") -> JSONObject()
                .put("type", "quic")
                .put("tag", tag)
                .put("server", host)
                .put("server_port", port ?: 853)
            else -> JSONObject()
                .put("type", "udp")
                .put("tag", tag)
                .put("server", ep)
                .put("server_port", 53)
        }
    }

    /**
     * SNI for a DoH endpoint addressed by IP: the presets ship bare IPs
     * (https://1.1.1.1/dns-query) and TLS to an IP needs a real server name.
     */
    private fun tlsServerName(host: String): String = when (host) {
        "1.1.1.1", "1.0.0.1" -> "cloudflare-dns.com"
        "8.8.8.8", "8.8.4.4" -> "dns.google"
        "9.9.9.9", "149.112.112.112" -> "dns.quad9.net"
        else -> host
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

    /**
     * REALITY public key, the opposite normalization: sing-box 1.14 and Mihomo
     * both decode it with raw URL-safe base64, so a padded or standard-alphabet
     * key is rejected ("illegal base64 data") and the core never starts.
     */
    fun normalizeRealityKey(key: String): String =
        key.trim().replace('+', '-').replace('/', '_').trimEnd('=')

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
            if (profile.publicKey.isNotBlank()) reality.put("public_key", normalizeRealityKey(profile.publicKey))
            if (profile.shortId.isNotBlank()) reality.put("short_id", profile.shortId)
            tls.put("reality", reality)
        }
        return tls
    }
}
