package io.aimobix.vpn.engine.xray

import java.net.URLDecoder
import java.util.Base64
import java.util.Locale

/**
 * Pure-Kotlin share-link parser for the Xray method.
 *
 * Ports the proven parsing mechanics of DicodePing's v2rayNG fork (vmess://,
 * vless://, trojan://, ss:// SIP002+legacy, hysteria2://, wireguard://) without
 * its MMKV/Android baggage, so every rule is unit-testable on the JVM.
 * Only the fields the Xray outbound builder needs are kept.
 */
data class XrayProfile(
    val protocol: String, // vmess|vless|trojan|shadowsocks|hysteria2|wireguard|socks|http
    val remarks: String = "",
    val server: String = "",
    val serverPort: Int = 0,
    /** uuid (vmess/vless), password (trojan/ss/hy2), secretKey part (wireguard uses [secretKey]). */
    val password: String = "",
    val method: String = "", // vmess security / vless encryption / ss method
    val network: String = "tcp",
    val security: String = "", // tls|reality|""
    val sn: String = "", // sni
    val host: String = "",
    val path: String = "",
    val headerType: String = "",
    val flow: String = "",
    val fingerprint: String = "",
    val alpn: String = "",
    val allowInsecure: Boolean = false,
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "",
    val serviceName: String = "",
    val authority: String = "",
    val seed: String = "",
    val mode: String = "",
    val obfsPassword: String = "",
    val username: String = "",
    val secretKey: String = "",
    val preSharedKey: String = "",
    val localAddress: String = "",
    val mtu: Int = 0,
    val reserved: String = "",
    val bandwidthUp: String = "",
    val bandwidthDown: String = "",
    val portHopping: String = "",
    val portHoppingInterval: String = "",
    val finalMaskRaw: String = "",
) {
    val tag: String
        get() = buildString {
            append(protocol.uppercase(Locale.US))
            append('|')
            append(server)
            append(':')
            append(serverPort)
            append('|')
            append(password.ifBlank { secretKey })
            append('|')
            append(remarks)
        }
}

object XrayLinkParser {

    private val schemeRegex = Regex("""^([a-zA-Z][a-zA-Z0-9+.-]*)://""")

    /** Parses one share link; null when the link is not a supported protocol. */
    fun parse(raw: String): XrayProfile? {
        val link = raw.trim()
        if (link.isEmpty()) return null
        val scheme = schemeRegex.find(link)?.groupValues?.getOrNull(1)?.lowercase(Locale.US) ?: return null
        return try {
            when (scheme) {
                "vmess" -> parseVmess(link)
                "vless" -> parseUriLink(link, "vless")
                "trojan" -> parseUriLink(link, "trojan")
                "ss" -> parseShadowsocks(link)
                "hysteria2", "hy2" -> parseUriLink(link, "hysteria2")
                "wireguard" -> parseWireguard(link)
                "socks", "socks5", "socks4" -> parseSocks(link)
                "http", "https" -> parseHttp(link)
                else -> null
            }
        } catch (t: Throwable) {
            null
        }
    }

    /** Parses a whole subscription body: plain link lines or base64 whole-body. */
    fun parseSubscription(body: String): List<XrayProfile> {
        val text = body.trim()
        if (text.isEmpty()) return emptyList()
        val lines = text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val direct = lines.mapNotNull { parse(it) }
        if (direct.isNotEmpty()) return direct
        // Whole-body base64 (classic subscription encoding).
        val decoded = runCatching {
            String(Base64.getMimeDecoder().decode(text.replace(Regex("\\s"), "")), Charsets.UTF_8)
        }.getOrNull() ?: return emptyList()
        return decoded.lineSequence().mapNotNull { parse(it.trim()) }.toList()
    }

    // ------------------------------------------------------------- vmess

    private fun parseVmess(link: String): XrayProfile? {
        val payload = link.removePrefix("vmess://").substringBefore('#')
        val json: String
        if (payload.contains('{')) {
            json = payload
        } else {
            json = runCatching {
                String(Base64.getMimeDecoder().decode(payload), Charsets.UTF_8)
            }.getOrNull() ?: return null
        }
        fun field(name: String): String =
            Regex(""""$name"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.getOrNull(1).orEmpty()
        fun intField(name: String): Int =
            Regex(""""$name"\s*:\s*(\d+)""").find(json)?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
        val remarks = field("ps").ifBlank { field("remark") }
        val server = field("add").ifBlank { field("address") }
        val port = intField("port").takeIf { it > 0 } ?: field("port").toIntOrNull() ?: 0
        val id = field("id").ifBlank { field("uuid") }
        if (id.isBlank() || server.isBlank() || port <= 0) return null
        val network = field("net").ifBlank { "tcp" }.lowercase(Locale.US)
        val tls = field("tls")
        val sni = field("sni").ifBlank { field("host") }
        return XrayProfile(
            protocol = "vmess",
            remarks = safeRemark(remarks, link),
            server = server,
            serverPort = port,
            password = id,
            method = field("scy").ifBlank { "auto" },
            network = network,
            security = tls,
            host = field("host"),
            path = field("path"),
            headerType = field("type"),
            sn = sni,
            fingerprint = field("fp"),
            alpn = field("alpn"),
            allowInsecure = field("allowInsecure").equals("true", true) || field("insecure").equals("true", true),
        )
    }

    // ------------------------------------------------- vless/trojan/hy2 (URI form)

    private fun parseUriLink(link: String, protocol: String): XrayProfile? {
        val uri = runCatching { java.net.URI(link) }.getOrNull() ?: return null
        val userInfo = uri.rawUserInfo?.let { urlDecode(it) }.orEmpty()
        val host = uri.host.orEmpty()
        val port = uri.port.takeIf { it > 0 } ?: 443
        if (host.isBlank()) return null
        val query = parseQuery(uri.rawQuery.orEmpty())
        val remarks = fragmentOf(link)
        return XrayProfile(
            protocol = protocol,
            remarks = safeRemark(remarks, link),
            server = host,
            serverPort = port,
            password = userInfo,
            method = query["encryption"]?.ifBlank { null }
                ?: query["method"]?.ifBlank { null }
                ?: if (protocol == "vless") "none" else "",
            network = (query["type"] ?: query["network"] ?: "tcp").lowercase(Locale.US),
            security = query["security"].orEmpty(),
            sn = query["sni"].orEmpty(),
            host = query["host"].orEmpty(),
            path = query["path"]?.let { urlDecode(it) }.orEmpty(),
            headerType = query["headerType"].orEmpty(),
            flow = query["flow"].orEmpty(),
            fingerprint = query["fp"].orEmpty(),
            alpn = query["alpn"].orEmpty(),
            allowInsecure = query["allowInsecure"].equals("1", true) || query["insecure"].equals("1", true),
            publicKey = query["pbk"].orEmpty(),
            shortId = query["sid"].orEmpty(),
            spiderX = query["spx"].orEmpty(),
            serviceName = query["serviceName"].orEmpty(),
            authority = query["authority"].orEmpty(),
            seed = query["seed"].orEmpty(),
            mode = query["mode"].orEmpty(),
            obfsPassword = query["obfs-password"].orEmpty(),
            bandwidthUp = query["up"].orEmpty(),
            bandwidthDown = query["down"].orEmpty(),
            portHopping = query["ports"].orEmpty(),
            portHoppingInterval = query["portHoppingInterval"].orEmpty(),
        )
    }

    // ------------------------------------------------------------- shadowsocks

    private fun parseShadowsocks(link: String): XrayProfile? {
        // SIP002: ss://base64(method:password)@host:port#tag?plugin=...
        // Legacy: ss://base64(method:password@host:port)#tag
        val noFragment = link.substringBefore('#')
        val remarks = fragmentOf(link)
        val body = noFragment.removePrefix("ss://")
        val at = body.lastIndexOf('@')
        fun decodeUserinfo(s: String): Pair<String, String>? {
            val decoded = runCatching {
                String(Base64.getMimeDecoder().decode(s.padBase64()), Charsets.UTF_8)
            }.getOrNull() ?: s
            val colon = decoded.indexOf(':')
            if (colon <= 0) return null
            return decoded.substring(0, colon) to decoded.substring(colon + 1)
        }
        fun splitHostPort(s: String): Pair<String, Int>? {
            val colon = s.lastIndexOf(':')
            if (colon <= 0 || colon == s.length - 1) return null
            val port = s.substring(colon + 1).substringBefore('?').toIntOrNull() ?: return null
            return s.substring(0, colon) to port
        }
        val (methodPassword, hostPortStr, query) = when {
            at > 0 -> {
                val hp = splitHostPort(body.substring(at + 1)) ?: return null
                Triple(body.substring(0, at), hp, body.substring(at + 1))
            }
            else -> {
                val decoded = runCatching {
                    String(Base64.getMimeDecoder().decode(body.substringBefore('?').padBase64()), Charsets.UTF_8)
                }.getOrNull() ?: return null
                val a = decoded.lastIndexOf('@')
                if (a <= 0) return null
                val hp = splitHostPort(decoded.substring(a + 1)) ?: return null
                Triple(decoded.substring(0, a), hp, "")
            }
        }
        val (method, password) = decodeUserinfo(methodPassword) ?: return null
        val plugin = parseQuery(body.substringAfter('?', "")).let { it["plugin"].orEmpty() }
        val isObfs = plugin.contains("obfs=http") || plugin.contains("obfs-local")
        val obfsHost = if (isObfs) {
            Regex("""obfs-host=([^;]+)""").find(plugin)?.groupValues?.getOrNull(1).orEmpty()
        } else ""
        return XrayProfile(
            protocol = "shadowsocks",
            remarks = safeRemark(remarks, link),
            server = hostPortStr.first,
            serverPort = hostPortStr.second,
            password = password,
            method = method.lowercase(Locale.US),
            network = if (isObfs) "tcp" else "tcp",
            headerType = if (isObfs) "http" else "",
            host = obfsHost,
            path = if (isObfs) Regex("""path=([^;]+)""").find(plugin)?.groupValues?.getOrNull(1).orEmpty() else "",
        )
    }

    // ------------------------------------------------------------- wireguard

    private fun parseWireguard(link: String): XrayProfile? {
        val uri = runCatching { java.net.URI(link) }.getOrNull() ?: return null
        val host = uri.host.orEmpty()
        val port = uri.port.takeIf { it > 0 } ?: 51820
        if (host.isBlank()) return null
        val query = parseQuery(uri.rawQuery.orEmpty())
        val privateKey = uri.rawUserInfo?.let { urlDecode(it) }.orEmpty()
        return XrayProfile(
            protocol = "wireguard",
            remarks = safeRemark(fragmentOf(link), link),
            server = host,
            serverPort = port,
            secretKey = privateKey,
            publicKey = query["publickey"].orEmpty(),
            preSharedKey = query["presharedkey"].orEmpty(),
            localAddress = query["address"]?.let { urlDecode(it) }.orEmpty(),
            mtu = query["mtu"]?.toIntOrNull() ?: 1420,
            reserved = query["reserved"].orEmpty(),
            network = "tcp",
        )
    }

    // ------------------------------------------------------------- socks/http

    private fun parseSocks(link: String): XrayProfile? {
        val uri = runCatching { java.net.URI(link) }.getOrNull() ?: return null
        val host = uri.host.orEmpty()
        if (host.isBlank()) return null
        val userInfo = uri.rawUserInfo?.let { urlDecode(it) }.orEmpty()
        val (user, pass) = if (userInfo.contains(':')) {
            userInfo.substringBefore(':') to userInfo.substringAfter(':')
        } else "" to ""
        // userInfo may itself be base64(method:password) style in some lists; keep raw otherwise.
        return XrayProfile(
            protocol = "socks",
            remarks = safeRemark(fragmentOf(link), link),
            server = host,
            serverPort = uri.port.takeIf { it > 0 } ?: 1080,
            password = pass,
            username = user,
        )
    }

    private fun parseHttp(link: String): XrayProfile? {
        val uri = runCatching { java.net.URI(link) }.getOrNull() ?: return null
        val host = uri.host.orEmpty()
        if (host.isBlank()) return null
        val userInfo = uri.rawUserInfo?.let { urlDecode(it) }.orEmpty()
        val (user, pass) = if (userInfo.contains(':')) {
            userInfo.substringBefore(':') to userInfo.substringAfter(':')
        } else "" to ""
        return XrayProfile(
            protocol = "http",
            remarks = safeRemark(fragmentOf(link), link),
            server = host,
            serverPort = uri.port.takeIf { it > 0 } ?: 80,
            password = pass,
            username = user,
            security = if (link.startsWith("https://", true)) "tls" else "",
            sn = host,
        )
    }

    // ------------------------------------------------------------- helpers

    private fun fragmentOf(link: String): String =
        link.substringAfter('#', "").let { runCatching { urlDecode(it) }.getOrDefault(it) }

    private fun safeRemark(remark: String, link: String): String {
        val clean = remark.trim().replace(Regex("[\\p{Cc}\\[\\]]"), " ")
        if (clean.isNotBlank()) return clean
        val host = runCatching { java.net.URI(link).host }.getOrNull().orEmpty()
        return host.ifBlank { "server" }
    }

    private fun parseQuery(raw: String): Map<String, String> {
        if (raw.isBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val key = if (eq >= 0) pair.substring(0, eq) else pair
            val value = if (eq >= 0) pair.substring(eq + 1) else ""
            out[urlDecode(key)] = urlDecode(value)
        }
        return out
    }

    private fun urlDecode(s: String): String =
        runCatching { URLDecoder.decode(s, "UTF-8") }.getOrDefault(s)

    private fun String.padBase64(): String {
        val core = trim().trimEnd('=')
        val rem = core.length % 4
        return if (rem == 0) core else core + "=".repeat(4 - rem)
    }
}
