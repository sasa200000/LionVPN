package io.aimobix.vpn.engine.xray

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the Xray core JSON config for one profile.
 *
 * The outbound shapes follow DicodePing's CoreOutboundBuilder (the proven
 * v2rayNG mapping), reduced to a single outbound: transports tcp/ws/h2/grpc/
 * httpupgrade/xhttp/kcp, security tls/reality, hysteria2 + salamander obfs,
 * wireguard peers, socks/http users. Mux is intentionally off (v2rayNG
 * default off; several protocols forbid it).
 *
 * The probe config carries a loopback SOCKS inbound (latency measurement);
 * the live tunnel config carries a TUN inbound — the core only opens the fd
 * handed by startLoop(config, tunFd) while starting that inbound.
 */
object XrayConfigBuilder {

    const val TUNNEL_TAG = "proxy"
    const val PROBE_SOCKS_PORT = 10819

    /** Matches the VPN interface MTU used by every engine in this app. */
    private const val TUN_MTU = 1400

    fun buildTunnelConfig(profile: XrayProfile, dnsServers: List<String>, blockAds: Boolean, adBlockDomainCount: Int): String {
        val root = baseRoot(dnsServers, blockAds)
        // The core reads xray.tun.fd ONLY while starting a declared TUN
        // inbound (proxy/tun.NewTun reads the env). An empty inbounds array
        // left the descriptor unopened: the tunnel started, "verified", and
        // carried nothing — "connects but pages never open".
        val tunInbound = JSONObject()
            .put("tag", "tun-in")
            .put("protocol", "tun")
            .put("settings", JSONObject().put("mtu", TUN_MTU))
        root.put("inbounds", JSONArray().put(tunInbound))
        val outbounds = JSONArray().put(outboundOf(profile))
        // dns-out + block are referenced by the routing rules.
        outbounds.put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
        if (blockAds) {
            outbounds.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        }
        root.put("outbounds", outbounds)
        root.put("routing", routing(blockAds))
        return root.toString()
    }

    fun buildProbeConfig(profile: XrayProfile): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "warning"))
        val inbound = JSONObject()
            .put("tag", "probe-in")
            .put("listen", "127.0.0.1")
            .put("port", PROBE_SOCKS_PORT)
            .put("protocol", "socks")
            .put("settings", JSONObject().put("udp", true))
        root.put("inbounds", JSONArray().put(inbound))
        root.put("outbounds", JSONArray().put(outboundOf(profile)))
        root.put("routing", JSONObject()
            .put("domainStrategy", "AsIs")
            .put("rules", JSONArray().put(
                JSONObject()
                    .put("type", "field")
                    .put("inboundTag", JSONArray().put("probe-in"))
                    .put("outboundTag", TUNNEL_TAG)
            )))
        return root.toString()
    }

    private fun baseRoot(dnsServers: List<String>, blockAds: Boolean): JSONObject {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "warning"))
        val dns = JSONObject()
        val servers = JSONArray()
        dnsServers.filter { it.isNotBlank() }.forEach { servers.put(it) }
        if (servers.length() == 0) servers.put("1.1.1.1")
        dns.put("servers", servers)
        dns.put("tag", "dns-in")
        root.put("dns", dns)
        return root
    }

    private fun routing(blockAds: Boolean): JSONObject {
        val rules = JSONArray()
        // DNS queries stay inside the core.
        rules.put(JSONObject()
            .put("type", "field")
            .put("port", "53")
            .put("outboundTag", "dns-out")
        )
        if (blockAds) {
            rules.put(JSONObject()
                .put("type", "field")
                .put("domain", JSONArray().put("geosite:category-ads-all"))
                .put("outboundTag", "block")
            )
        }
        val r = JSONObject()
            .put("domainStrategy", "AsIs")
            .put("rules", rules)
        return r
    }

    /** dns-out + block pseudo-outbounds are appended by [withStandalone] callers. */
    fun outboundOf(profile: XrayProfile): JSONObject {
        val out = JSONObject()
        out.put("tag", TUNNEL_TAG)
        out.put("protocol", when (profile.protocol) {
            "hysteria2" -> "hysteria"
            "shadowsocks" -> "shadowsocks"
            else -> profile.protocol
        })
        when (profile.protocol) {
            // The bundled core dropped the nested vnext/servers arrays for every
            // protocol ("removed and migrated to flat settings") — flat form or
            // the config dies at parse (seen live: VLESS vnext rejection).
            "vmess" -> out.put("settings", JSONObject()
                .put("address", profile.server)
                .put("port", profile.serverPort)
                .put("id", profile.password)
                .put("security", profile.method.ifBlank { "auto" })
            )
            // encryption is mandatory in the flat form (empty -> core error).
            "vless" -> out.put("settings", JSONObject()
                .put("address", profile.server)
                .put("port", profile.serverPort)
                .put("id", profile.password)
                .put("encryption", profile.method.ifBlank { "none" })
                .put("flow", profile.flow.ifBlank { JSONObject.NULL })
            )
            "trojan" -> out.put("settings", JSONObject()
                .put("address", profile.server)
                .put("port", profile.serverPort)
                .put("password", profile.password)
            )
            // The bundled core dropped the legacy `settings.servers` array for
            // shadowsocks ("removed and migrated to flat settings") — emit the
            // flat form or every ss:// connect/probe dies at config parse.
            "shadowsocks" -> out.put("settings", JSONObject()
                .put("address", profile.server)
                .put("port", profile.serverPort)
                .put("method", profile.method.ifBlank { "2022-blake3-aes-128-gcm" })
                .put("password", profile.password)
            )
            "socks" -> {
                val settings = JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.serverPort)
                if (profile.username.isNotBlank()) {
                    settings.put("user", profile.username)
                    settings.put("pass", profile.password)
                }
                out.put("settings", settings)
            }
            "http" -> {
                val settings = JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.serverPort)
                if (profile.username.isNotBlank()) {
                    settings.put("user", profile.username)
                    settings.put("pass", profile.password)
                }
                out.put("settings", settings)
            }
            "hysteria2" -> out.put("settings", JSONObject()
                .put("address", profile.server)
                .put("port", profile.serverPort)
                .put("version", 2)
            )
            "wireguard" -> {
                val peer = JSONObject()
                    .put("publicKey", profile.publicKey)
                    .put("endpoint", "${profile.server}:${profile.serverPort}")
                if (profile.preSharedKey.isNotBlank()) peer.put("preSharedKey", profile.preSharedKey)
                val addresses = profile.localAddress.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                val settings = JSONObject()
                    .put("secretKey", profile.secretKey)
                    .put("address", JSONArray(addresses.ifEmpty { listOf("172.16.0.2/32") }))
                    .put("peers", JSONArray().put(peer))
                    .put("mtu", if (profile.mtu > 0) profile.mtu else 1420)
                val reserved = profile.reserved.split(",").map { it.trim().toIntOrNull() }.filterNotNull()
                if (reserved.isNotEmpty()) settings.put("reserved", JSONArray(reserved))
                out.put("settings", settings)
            }
        }
        streamSettingsOf(profile)?.let { out.put("streamSettings", it) }
        return out
    }

    private fun streamSettingsOf(profile: XrayProfile): JSONObject? {
        if (profile.protocol == "wireguard" || profile.protocol == "socks") return null
        val ss = JSONObject()
        val network = when (profile.protocol) {
            "hysteria2" -> "hysteria"
            else -> profile.network.ifBlank { "tcp" }
        }
        ss.put("network", network)
        var sni: String? = null
        when (network) {
            "tcp" -> {
                val tcp = JSONObject()
                val header = JSONObject()
                if (profile.headerType == "http") {
                    header.put("type", "http")
                    header.put("request", httpRequest(profile))
                    sni = profile.host.split(",").firstOrNull()?.trim()
                } else {
                    header.put("type", "none")
                    sni = profile.host.ifBlank { null }
                }
                tcp.put("header", header)
                ss.put("tcpSettings", tcp)
            }
            "ws" -> {
                val ws = JSONObject()
                    .put("host", profile.host)
                    .put("path", profile.path.ifBlank { "/" })
                sni = profile.host.ifBlank { null }
                ss.put("wsSettings", ws)
            }
            "httpupgrade" -> {
                val hu = JSONObject()
                    .put("host", profile.host)
                    .put("path", profile.path.ifBlank { "/" })
                sni = profile.host.ifBlank { null }
                ss.put("httpupgradeSettings", hu)
            }
            "h2", "http" -> {
                ss.put("network", "h2")
                val hosts = profile.host.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                val h2 = JSONObject()
                    .put("host", JSONArray(hosts))
                    .put("path", profile.path.ifBlank { "/" })
                sni = hosts.firstOrNull()
                ss.put("httpSettings", h2)
            }
            "grpc" -> {
                val grpc = JSONObject()
                    .put("serviceName", profile.serviceName)
                    .put("multiMode", profile.mode == "multi")
                    .put("idle_timeout", 60)
                    .put("health_check_timeout", 20)
                if (profile.authority.isNotBlank()) grpc.put("authority", profile.authority)
                sni = profile.authority.ifBlank { null }
                ss.put("grpcSettings", grpc)
            }
            "xhttp" -> {
                val xhttp = JSONObject()
                    .put("host", profile.host)
                    .put("path", profile.path.ifBlank { "/" })
                if (profile.mode.isNotBlank()) xhttp.put("mode", profile.mode)
                sni = profile.host.ifBlank { null }
                ss.put("xhttpSettings", xhttp)
            }
            "kcp", "mkcp" -> {
                ss.put("network", "kcp")
                val kcp = JSONObject()
                    .put("mtu", 1350)
                    .put("tti", 50)
                    .put("uplinkCapacity", 5)
                    .put("downlinkCapacity", 20)
                    .put("congestion", false)
                    .put("header", JSONObject().put("type", if (profile.headerType.isBlank()) "none" else profile.headerType))
                if (profile.seed.isNotBlank()) kcp.put("seed", profile.seed)
                ss.put("kcpSettings", kcp)
            }
            "hysteria" -> {
                val hysteria = JSONObject()
                    .put("version", 2)
                    .put("auth", profile.password)
                ss.put("hysteriaSettings", hysteria)
                val quicParams = JSONObject()
                val up = profile.bandwidthUp.trim()
                val down = profile.bandwidthDown.trim()
                if (up.isNotBlank()) quicParams.put("brutalUp", up)
                if (down.isNotBlank()) quicParams.put("brutalDown", down)
                if (up.isNotBlank() || down.isNotBlank()) quicParams.put("congestion", "brutal")
                if (profile.portHopping.isNotBlank()) {
                    val interval = normalizeHopInterval(profile.portHoppingInterval)
                    quicParams.put("udpHop", JSONObject()
                        .put("ports", profile.portHopping)
                        .put("interval", interval)
                    )
                }
                val finalMask = JSONObject().put("quicParams", quicParams)
                if (profile.obfsPassword.isNotBlank()) {
                    finalMask.put("udp", JSONArray().put(JSONObject()
                        .put("type", "salamander")
                        .put("settings", JSONObject().put("password", profile.obfsPassword))
                    ))
                }
                ss.put("finalmask", finalMask)
            }
        }
        // TLS / REALITY
        val security = profile.security.trim().lowercase()
        if (security == "tls" || security == "reality") {
            ss.put("security", security)
            val tls = JSONObject()
            tls.put("allowInsecure", profile.allowInsecure)
            val serverName = profile.sn.ifBlank { sni }.orEmpty()
            if (serverName.isNotBlank()) tls.put("serverName", serverName)
            if (profile.fingerprint.isNotBlank()) tls.put("fingerprint", profile.fingerprint)
            val alpnList = profile.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            if (alpnList.isNotEmpty()) tls.put("alpn", JSONArray(alpnList))
            else if (profile.protocol == "hysteria2") tls.put("alpn", JSONArray().put("h3"))
            if (security == "reality") {
                if (profile.publicKey.isNotBlank()) tls.put("publicKey", normalizeRealityKey(profile.publicKey))
                if (profile.shortId.isNotBlank()) tls.put("shortId", profile.shortId)
                if (profile.spiderX.isNotBlank()) tls.put("spiderX", profile.spiderX)
                if (profile.fingerprint.isBlank()) tls.put("fingerprint", "chrome")
                ss.put("realitySettings", tls)
            } else {
                ss.put("tlsSettings", tls)
            }
        }
        return ss
    }

    private fun httpRequest(profile: XrayProfile): JSONObject {
        val hosts = profile.host.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        val paths = profile.path.split(",").map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("/") }
        val headers = JSONObject()
            .put("User-Agent", JSONArray().put("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.122 Mobile Safari/537.36"))
            .put("Accept-Encoding", JSONArray().put("gzip, deflate"))
            .put("Connection", JSONArray().put("keep-alive"))
            .put("Pragma", JSONArray().put("no-cache"))
        if (hosts.isNotEmpty()) headers.put("Host", JSONArray(hosts))
        return JSONObject()
            .put("version", "1.1")
            .put("method", "GET")
            .put("path", JSONArray(paths))
            .put("headers", headers)
    }

    /**
     * REALITY public key: Xray 26.x decodes it with raw URL-safe base64, so a
     * padded key ("...=") or a standard-alphabet key ("+"/") is rejected with
     * `Failed to build REALITY config` and the core never starts - the connect
     * then times out. Share links carry the key exactly as the panel emitted
     * it, so it must be normalized here rather than trusted verbatim.
     */
    private fun normalizeRealityKey(key: String): String =
        key.trim().replace('+', '-').replace('/', '_').trimEnd('=')

    private fun normalizeHopInterval(raw: String): String {
        val text = raw.trim()
        if (text.isBlank()) return "30"
        val single = text.toIntOrNull()
        if (single != null) return if (single < 5) "30" else text
        val parts = text.split('-').map { it.trim().toIntOrNull() }
        if (parts.size == 2 && parts[0] != null && parts[1] != null) {
            val start = maxOf(5, parts[0]!!)
            val end = maxOf(start, parts[1]!!)
            return "$start-$end"
        }
        return "30"
    }
}
