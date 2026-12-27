package io.aimobix.vpn.engine.outline

import android.content.Context
import io.aimobix.vpn.engine.xray.XrayLinkParser
import io.aimobix.vpn.engine.xray.XrayProfile
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Key store for the Outline method: free Shadowsocks (`ss://`) lists from
 * public GitHub feeds plus any key the user pasted.
 *
 * Outline keys ARE share links, so parsing is [XrayLinkParser]'s job and the
 * tunnel itself is the Xray core's — this store only decides WHICH keys exist.
 * Sources are plain-text lists rebuilt by their owners continuously; each is
 * asked at raw.githubusercontent first and at its jsDelivr copy when GitHub is
 * filtered. Keys are cached as raw link lines in `filesDir/outline/keys.txt`,
 * so a total fetch failure never empties the list. User keys always come
 * first and win the dedupe.
 */
object OutlineStore {

    const val ID = "outline"

    /** A public ss:// list: fetched from raw.githubusercontent, mirrored on jsDelivr. */
    private data class Source(val label: String, val repo: String, val branch: String, val path: String) {
        val rawUrl: String get() = "https://raw.githubusercontent.com/$repo/$branch/$path"
        val mirrorUrl: String get() = "https://cdn.jsdelivr.net/gh/$repo@$branch/$path"
    }

    private val SOURCES: List<Source> = listOf(
        Source("ShadowsocksAggregator", "mahdibland/ShadowsocksAggregator", "master", "sub/splitted/ss.txt"),
        Source("OpenRay", "sakha1370/OpenRay", "main", "output/kind/ss.txt"),
        Source("barry-far", "barry-far/V2ray-Config", "main", "Splitted-By-Protocol/ss.txt"),
    )

    private const val PREFS = "outline_method"
    private const val KEY_SELECTED = "selected_tag"
    private const val KEY_USER_KEYS = "user_keys"

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            // Short on purpose: refresh must answer in seconds even when the
            // feed hosts are blackholed — 15/30/45s timeouts made a refresh
            // take minutes and look dead ("refresh does nothing").
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .callTimeout(8, TimeUnit.SECONDS)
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

    /** The user's own keys, one `ss://` line each. */
    fun userKeys(context: Context): List<String> {
        val raw = prefs(context).getString(KEY_USER_KEYS, "").orEmpty()
        return raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    }

    fun setUserKeys(context: Context, keys: List<String>) {
        prefs(context).edit().putString(KEY_USER_KEYS, keys.joinToString("\n")).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun cacheFile(context: Context): File {
        val dir = File(context.applicationContext.filesDir, "outline")
        if (!dir.exists()) dir.mkdirs()
        return File(dir, "keys.txt")
    }

    /** Raw cached link lines from the last successful fetch. */
    fun loadCached(context: Context): List<String> {
        val file = cacheFile(context)
        if (!file.isFile) return emptyList()
        val body = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return emptyList()
        return body.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    }

    fun saveCached(context: Context, lines: List<String>) {
        runCatching { cacheFile(context).writeText(lines.joinToString("\n"), Charsets.UTF_8) }
    }

    /**
     * Every `ss://` line of a list body, plain or base64 whole-body (the
     * classic subscription encoding). Pure — unit tests drive it directly.
     */
    fun ssLines(body: String): List<String> {
        val text = body.trim()
        if (text.isEmpty()) return emptyList()
        val direct = text.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("ss://") }
            .toList()
        if (direct.isNotEmpty()) return direct
        val decoded = runCatching {
            String(Base64.getMimeDecoder().decode(text.replace(Regex("\\s"), "")), Charsets.UTF_8)
        }.getOrNull() ?: return emptyList()
        return decoded.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("ss://") }
            .toList()
    }

    /** Parses lines, keeps Shadowsocks only, dedupes by tag, order (and user-key priority) preserved. */
    fun parseOutline(lines: List<String>): List<XrayProfile> {
        val seen = LinkedHashMap<String, XrayProfile>()
        for (line in lines) {
            val profile = XrayLinkParser.parse(line) ?: continue
            if (profile.protocol != "shadowsocks") continue
            seen.putIfAbsent(profile.tag, profile)
        }
        return seen.values.toList()
    }

    /**
     * Merges user keys (always first) with the cache and — when [fetchRemote]
     * — every source. On total fetch failure the previous cache is kept
     * instead of emptying the list.
     */
    fun fetchAndMerge(context: Context, fetchRemote: Boolean): List<XrayProfile> {
        val lines = LinkedHashSet<String>()
        userKeys(context).forEach { lines.add(it) }
        if (!fetchRemote) {
            loadCached(context).forEach { lines.add(it) }
            return parseOutline(lines.toList())
        }
        val fetched = LinkedHashSet<String>()
        for (source in SOURCES) {
            val body = fetchText(source.rawUrl) ?: fetchText(source.mirrorUrl) ?: continue
            ssLines(body).forEach { fetched.add(it) }
        }
        if (fetched.isEmpty()) {
            loadCached(context).forEach { lines.add(it) }
        } else {
            saveCached(context, fetched.toList())
            fetched.forEach { lines.add(it) }
        }
        return parseOutline(lines.toList())
    }

    private fun fetchText(url: String): String? {
        val request = Request.Builder().url(url).build()
        return runCatching {
            client.newCall(request).execute().use { resp ->
                if (!resp.isSuccessful) null else resp.body?.string()
            }
        }.getOrNull()
    }
}
