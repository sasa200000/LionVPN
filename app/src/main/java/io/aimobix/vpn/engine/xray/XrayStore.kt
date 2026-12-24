package io.aimobix.vpn.engine.xray

import android.content.Context
import io.aimobix.vpn.model.ServerConfigItem
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Subscription store for the Xray method.
 *
 * Sources (same open feeds DicodePing ships by default):
 *  - DicodeConfigChecker sub.txt       (mcodersir/DicodeConfigChecker)
 *  - Serverless-for-Iran JSON          (patterniha/Serverless-for-Iran)
 *  - Free-Configs configs.txt          (patterniha/Free-Configs)
 * Plus any user-pasted links (stored as profiles).
 *
 * Parsed profiles are cached in `filesDir/xray/profiles.json` keyed by
 * [XrayProfile.tag]; the raw link is kept so latency probes and connect
 * rebuild the exact same outbound. No secrets leave the device except the
 * subscription fetches themselves.
 */
object XrayStore {

    const val ID = "xray"

    private val SOURCES: List<Pair<String, String>> = listOf(
        "DicodeNV" to "https://raw.githubusercontent.com/mcodersir/DicodeConfigChecker/main/sub.txt",
        "Serverless" to "https://raw.githubusercontent.com/patterniha/Serverless-for-Iran/refs/heads/main/Subscription/Serverless-for-Iran.json",
        "FreeConfigs" to "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt",
    )

    private const val PREFS = "xray_method"
    private const val KEY_SELECTED = "selected_tag"
    private const val KEY_USER_LINKS = "user_links"

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(45, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    fun selectedTag(context: Context): String =
        prefs(context).getString(KEY_SELECTED, "auto").orEmpty().let {
            if (it.isBlank() || it == "fastest") "auto" else it
        }

    fun setSelectedTag(context: Context, tag: String) {
        prefs(context).edit().putString(KEY_SELECTED, tag.ifBlank { "auto" }).apply()
    }

    fun userLinks(context: Context): List<String> {
        val raw = prefs(context).getString(KEY_USER_LINKS, "").orEmpty()
        return raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    }

    fun setUserLinks(context: Context, links: List<String>) {
        prefs(context).edit().putString(KEY_USER_LINKS, links.joinToString("\n")).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun cacheFile(context: Context): File {
        val dir = File(context.applicationContext.filesDir, "xray")
        if (!dir.exists()) dir.mkdirs()
        return File(dir, "profiles.json")
    }

    /** Cached profiles (last successful fetch). Empty when nothing fetched yet. */
    fun loadCached(context: Context): List<XrayProfile> {
        val file = cacheFile(context)
        if (!file.isFile) return emptyList()
        val body = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return emptyList()
        return decodeProfiles(body)
    }

    fun saveCached(context: Context, profiles: List<XrayProfile>) {
        runCatching {
            val arr = org.json.JSONArray()
            for (p in profiles) {
                arr.put(JSONObject()
                    .put("protocol", p.protocol)
                    .put("remarks", p.remarks)
                    .put("server", p.server)
                    .put("port", p.serverPort)
                    .put("password", p.password)
                    .put("method", p.method)
                    .put("network", p.network)
                    .put("security", p.security)
                    .put("sn", p.sn)
                    .put("host", p.host)
                    .put("path", p.path)
                    .put("headerType", p.headerType)
                    .put("flow", p.flow)
                    .put("fingerprint", p.fingerprint)
                    .put("alpn", p.alpn)
                    .put("allowInsecure", p.allowInsecure)
                    .put("publicKey", p.publicKey)
                    .put("shortId", p.shortId)
                    .put("spiderX", p.spiderX)
                    .put("serviceName", p.serviceName)
                    .put("authority", p.authority)
                    .put("seed", p.seed)
                    .put("mode", p.mode)
                    .put("obfsPassword", p.obfsPassword)
                    .put("username", p.username)
                    .put("secretKey", p.secretKey)
                    .put("preSharedKey", p.preSharedKey)
                    .put("localAddress", p.localAddress)
                    .put("mtu", p.mtu)
                    .put("reserved", p.reserved)
                    .put("bandwidthUp", p.bandwidthUp)
                    .put("bandwidthDown", p.bandwidthDown)
                    .put("portHopping", p.portHopping)
                    .put("portHoppingInterval", p.portHoppingInterval)
                )
            }
            cacheFile(context).writeText(arr.toString(), Charsets.UTF_8)
        }
    }

    private fun decodeProfiles(body: String): List<XrayProfile> {
        val arr = runCatching { org.json.JSONArray(body) }.getOrNull() ?: return emptyList()
        val out = ArrayList<XrayProfile>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            fun s(k: String) = o.optString(k, "")
            out.add(XrayProfile(
                protocol = s("protocol"),
                remarks = s("remarks"),
                server = s("server"),
                serverPort = o.optInt("port", 0),
                password = s("password"),
                method = s("method"),
                network = s("network").ifBlank { "tcp" },
                security = s("security"),
                sn = s("sn"),
                host = s("host"),
                path = s("path"),
                headerType = s("headerType"),
                flow = s("flow"),
                fingerprint = s("fingerprint"),
                alpn = s("alpn"),
                allowInsecure = o.optBoolean("allowInsecure", false),
                publicKey = s("publicKey"),
                shortId = s("shortId"),
                spiderX = s("spiderX"),
                serviceName = s("serviceName"),
                authority = s("authority"),
                seed = s("seed"),
                mode = s("mode"),
                obfsPassword = s("obfsPassword"),
                username = s("username"),
                secretKey = s("secretKey"),
                preSharedKey = s("preSharedKey"),
                localAddress = s("localAddress"),
                mtu = o.optInt("mtu", 0),
                reserved = s("reserved"),
                bandwidthUp = s("bandwidthUp"),
                bandwidthDown = s("bandwidthDown"),
                portHopping = s("portHopping"),
                portHoppingInterval = s("portHoppingInterval"),
            ))
        }
        return out.filter { it.server.isNotBlank() && it.serverPort > 0 }
    }

    /**
     * Fetches every enabled source plus user links, parses, dedupes by tag and
     * saves the merged list. Returns the merged profiles; on total failure the
     * previous cache is returned unchanged.
     */
    fun fetchAndMerge(context: Context, fetchRemote: Boolean): List<XrayProfile> {
        val merged = LinkedHashMap<String, XrayProfile>()
        // User links always first (they win dedupe).
        for (link in userLinks(context)) {
            XrayLinkParser.parse(link)?.let { merged[it.tag] = it }
        }
        val cached = loadCached(context)
        if (!fetchRemote) {
            for (p in cached) merged.putIfAbsent(p.tag, p)
            return merged.values.toList()
        }
        var fetchedAny = false
        for ((_, url) in SOURCES) {
            val body = fetchText(url) ?: continue
            val parsed = parseSourceBody(body)
            if (parsed.isNotEmpty()) fetchedAny = true
            for (p in parsed) merged.putIfAbsent(p.tag, p)
        }
        if (fetchedAny) {
            saveCached(context, merged.values.toList())
        } else {
            for (p in cached) merged.putIfAbsent(p.tag, p)
        }
        return merged.values.toList()
    }

    /** Handles the JSON subscription shape as well as plain/base64 link lists. */
    fun parseSourceBody(body: String): List<XrayProfile> {
        val text = body.trim()
        if (text.isEmpty()) return emptyList()
        if (text.startsWith("[") || text.startsWith("{")) {
            val fromLinks = parseEmbeddedLinks(text)
            if (fromLinks.isNotEmpty()) return fromLinks
            // Maybe a JSON array of link strings.
            val arr = runCatching { org.json.JSONArray(text) }.getOrNull()
            if (arr != null) {
                val out = ArrayList<XrayProfile>()
                for (i in 0 until arr.length()) {
                    val item = arr.optString(i, "")
                    if (item.isNotBlank()) XrayLinkParser.parse(item)?.let { out.add(it) }
                }
                if (out.isNotEmpty()) return out
            }
        }
        return XrayLinkParser.parseSubscription(text)
    }

    private fun parseEmbeddedLinks(json: String): List<XrayProfile> {
        // Pull every scheme://... token out of the JSON text (keys are ignored).
        val regex = Regex("""[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'\\,\]}]+""")
        val out = ArrayList<XrayProfile>()
        for (m in regex.findAll(json)) {
            XrayLinkParser.parse(m.value)?.let { out.add(it) }
        }
        return out
    }

    private fun fetchText(url: String): String? {
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", "LionVPN/Xray")
            .build()
        return runCatching {
            client.newCall(request).execute().use { resp ->
                if (!resp.isSuccessful) null else resp.body?.string()
            }
        }.getOrNull()
    }

    fun toServerItems(profiles: List<XrayProfile>, selected: String, delays: Map<String, Int>): List<ServerConfigItem> {
        val effective = selected.ifBlank { "auto" }
        return profiles.map { p ->
            val isAuto = false
            ServerConfigItem(
                tag = p.tag,
                type = p.protocol,
                country = "",
                countryCode = "",
                city = "",
                serverHost = p.server,
                serverPort = p.serverPort,
                delayMs = delays[p.tag] ?: 0,
                consecutiveFailures = 0,
                isSelected = p.tag == effective,
                isAuto = isAuto,
                isLantern = false,
                protocolBadge = p.protocol.uppercase(Locale.US),
                protocolKind = p.protocol,
                serverName = p.remarks.ifBlank { "${p.server}:${p.serverPort}" },
            )
        }.sortedWith(
            compareBy<ServerConfigItem>(
                { if (it.delayMs > 0) 0 else 1 },
                { if (it.delayMs > 0) it.delayMs else Int.MAX_VALUE },
                { it.tag.lowercase(Locale.US) },
            )
        )
    }
}
