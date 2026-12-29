package io.aimobix.vpn.engine.core

import android.content.Context
import io.aimobix.vpn.engine.xray.XrayLinkParser
import io.aimobix.vpn.engine.xray.XrayProfile
import io.aimobix.vpn.engine.xray.XrayStore
import io.aimobix.vpn.model.ServerConfigItem
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Subscription store for the native-binary config engines (sing-box, Mihomo).
 *
 * Both consume the same open feeds as Xray (DicodeNV, Serverless-for-Iran,
 * Free-Configs) plus the user's pasted links, parsed by the proven
 * [XrayLinkParser] and shaped by [XrayStore.toServerItems]. Each engine keeps
 * its OWN selected tag, user links and profile cache so a choice in one never
 * changes the other.
 */
open class NativeCoreStore(private val engineId: String, private val engineLabel: String) {

    private val sources = listOf(
        "DicodeNV" to "https://raw.githubusercontent.com/mcodersir/DicodeConfigChecker/main/sub.txt",
        "Serverless" to "https://raw.githubusercontent.com/patterniha/Serverless-for-Iran/refs/heads/main/Subscription/Serverless-for-Iran.json",
        "FreeConfigs" to "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt",
    )

    private val client by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(45, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences("${engineId}_method", Context.MODE_PRIVATE)

    fun selectedTag(context: Context): String =
        prefs(context).getString(KEY_SELECTED, "auto").orEmpty().let {
            if (it.isBlank() || it == "fastest") "auto" else it
        }

    fun setSelectedTag(context: Context, tag: String) {
        prefs(context).edit().putString(KEY_SELECTED, tag.ifBlank { "auto" }).apply()
    }

    fun userLinks(context: Context): List<String> =
        prefs(context).getString(KEY_USER_LINKS, "").orEmpty()
            .lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()

    fun setUserLinks(context: Context, links: List<String>) {
        prefs(context).edit().putString(KEY_USER_LINKS, links.joinToString("\n")).apply()
    }

    private fun cacheFile(context: Context): File {
        val dir = File(context.applicationContext.filesDir, "${engineId}/profiles")
        if (!dir.exists()) dir.mkdirs()
        return File(dir, "profiles.json")
    }

    private fun loadCached(context: Context): List<XrayProfile> {
        val file = cacheFile(context)
        if (!file.isFile) return emptyList()
        val body = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return emptyList()
        val arr = runCatching { JSONArray(body) }.getOrNull() ?: return emptyList()
        val out = ArrayList<XrayProfile>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            decodeProfile(o)?.let { out.add(it) }
        }
        return out
    }

    private fun saveCached(context: Context, profiles: List<XrayProfile>) {
        runCatching {
            val arr = JSONArray()
            for (p in profiles) arr.put(encodeProfile(p))
            cacheFile(context).writeText(arr.toString(), Charsets.UTF_8)
        }
    }

    private fun fetchText(url: String): String? = runCatching {
        val request = Request.Builder().url(url)
            .header("User-Agent", "LionVPN/${engineLabel}")
            .build()
        client.newCall(request).execute().use { resp ->
            if (resp.isSuccessful) resp.body?.string() else null
        }
    }.getOrNull()

    /**
     * Merges user links first, then the previous cache, then (when
     * [fetchRemote]) every remote feed. A total network failure keeps the
     * previous cache untouched.
     */
    fun fetchAndMerge(context: Context, fetchRemote: Boolean): List<XrayProfile> {
        val merged = LinkedHashMap<String, XrayProfile>()
        for (link in userLinks(context)) {
            XrayLinkParser.parse(link)?.let { merged[it.tag] = it }
        }
        val cached = loadCached(context)
        if (!fetchRemote) {
            for (p in cached) merged.putIfAbsent(p.tag, p)
            return merged.values.toList()
        }
        var fetchedAny = false
        for ((_, url) in sources) {
            val body = fetchText(url) ?: continue
            val parsed = XrayStore.parseSourceBody(body)
            if (parsed.isNotEmpty()) fetchedAny = true
            for (p in parsed) merged.putIfAbsent(p.tag, p)
        }
        for (p in cached) merged.putIfAbsent(p.tag, p)
        if (fetchedAny) saveCached(context, merged.values.toList())
        return merged.values.toList()
    }

    fun toServerItems(
        profiles: List<XrayProfile>,
        selected: String,
        delays: Map<String, Int>,
    ): List<ServerConfigItem> = XrayStore.toServerItems(profiles, selected, delays)

    private fun encodeProfile(p: XrayProfile): JSONObject = JSONObject()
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

    private fun decodeProfile(o: JSONObject): XrayProfile? {
        fun s(k: String) = o.optString(k, "")
        val server = s("server")
        val port = o.optInt("port", 0)
        if (server.isBlank() || port <= 0) return null
        return XrayProfile(
            protocol = s("protocol"),
            remarks = s("remarks"),
            server = server,
            serverPort = port,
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
        )
    }

    companion object {
        const val KEY_SELECTED = "selected_tag"
        const val KEY_USER_LINKS = "user_links"
    }
}
