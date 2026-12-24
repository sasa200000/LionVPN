package io.aimobix.vpn.engine.core

import android.content.Context
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.service.AppLog
import java.util.concurrent.atomic.AtomicInteger

/**
 * Optional adult-content filter ("Child mode") for DNS names.
 *
 * The domain list is a real blocklist bundled as an asset
 * (`assets/adult/blocklist.txt`, ~950k entries from the BlocklistProject's
 * porn list plus StevenBlack's porn-only hosts, parent domains collapsed and
 * sorted). It is NOT parsed into a HashSet - that would cost tens of MB on a
 * phone. Instead the raw bytes are kept once (~18 MB) with a small offset
 * index, and lookups binary-search the sorted file, so memory stays around
 * 22 MB and a lookup is ~20 byte comparisons.
 *
 * It is checked next to AdBlock in the shared DNS layer, so every engine
 * that resolves names through [GlobalDnsResolver] is covered without
 * touching engine code.
 *
 * Honest limits (also stated in the UI): this is a DNS-level filter, not a
 * guarantee. Encrypted/private DNS, a different app, a cached video URL or a
 * direct IP can bypass it. Pair it with the system's parental lock.
 */
object AdultFilter {

    private const val PREFS = "lion_safety"
    private const val KEY_ENABLED = "adult_filter_enabled"
    private const val ASSET = "adult/blocklist.txt"

    @Volatile
    private var enabled: Boolean = false

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var appContext: Context? = null

    // The blocklist stays as raw bytes + line offsets (sorted file).
    @Volatile
    private var buf: ByteArray? = null

    @Volatile
    private var offsets: IntArray? = null

    @Volatile
    private var count: Int = 0

    private val blockedCount = AtomicInteger(0)

    /**
     * Core messaging domains that must never be blocked by this filter.
     * The bundled porn list contains look-alike mirrors such as
     * `telegram-porn.com` (different domains, so exact/parent matching would
     * not hit them), but an explicit allowlist here guarantees Telegram
     * itself (app + `t.me` links) stays reachable in Child mode and can
     * never be taken down by a future list refresh.
     */
    private val NEVER_BLOCK_SUFFIXES: Set<String> = setOf(
        "telegram.org",
        "t.me",
        "telegram.me",
        "telegram.dog",
        "tanaws.net",
    )

    /** True for core domains the adult filter must always let through. Pure (no Android). */
    fun isAlwaysAllowed(domain: String): Boolean {
        val host = domain.trim().lowercase().removeSuffix(".")
        if (host.isEmpty()) return false
        return NEVER_BLOCK_SUFFIXES.any { allowed -> host == allowed || host.endsWith(".$allowed") }
    }

    /** Extra keyword heuristics for mirrors the list does not know yet. */
    private val blockedKeywords: List<String> = listOf(
        "porn", "xxx", "hentai", "xnxx", "xvideo", "camgirl", "sexcam",
        "adultvideo", "nsfw", "javhd", "milf",
    )

    fun ensureLoaded(context: Context) {
        appContext = context.applicationContext
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            enabled = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEY_ENABLED, false)
            loaded = true
        }
    }

    fun isEnabled(context: Context? = null): Boolean {
        context?.let { ensureLoaded(it) }
        return enabled
    }

    fun setEnabled(context: Context, value: Boolean) {
        ensureLoaded(context)
        enabled = value
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, value).apply()
        AppLog.info(LogCategory.VPN, "Adult content filter -> $value")
    }

    fun blockedTotal(): Int = blockedCount.get()

    /** Number of domains in the bundled list (0 until it has been loaded). */
    fun domainCount(): Int = count

    /**
     * Loads the bundled list into memory once (raw bytes + offsets).
     * Safe from any thread; cheap to call repeatedly.
     */
    fun load(context: Context) {
        appContext = context.applicationContext
        if (buf != null) return
        synchronized(this) {
            if (buf != null) return
            runCatching {
                val bytes = context.applicationContext.assets.open(ASSET)
                    .use { it.readBytes() }
                var lines = 0
                for (b in bytes) if (b == 10.toByte()) lines++
                val offs = IntArray(lines)
                var idx = 0
                var start = 0
                for (i in bytes.indices) {
                    if (bytes[i] == 10.toByte()) {
                        if (i > start) offs[idx++] = start
                        start = i + 1
                    }
                }
                if (idx > 0 && start < bytes.size) offs[idx++] = start
                val sorted = IntArray(idx) { offs[it] }
                buf = bytes
                offsets = sorted
                count = idx
                AppLog.info(LogCategory.VPN, "Adult blocklist loaded: $idx domains")
            }.onFailure {
                AppLog.warn(LogCategory.VPN, "Adult blocklist could not be loaded: ${it.message}")
            }
        }
    }

    /** Exact lookup in the sorted blocklist (byte-wise binary search). */
    private fun listContains(host: String): Boolean {
        val b = buf ?: return false
        val offs = offsets ?: return false
        val target = host.toByteArray(Charsets.US_ASCII)
        var lo = 0
        var hi = count - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val cmp = compareEntry(b, offs[mid], target)
            when {
                cmp == 0 -> return true
                cmp < 0 -> lo = mid + 1
                else -> hi = mid - 1
            }
        }
        return false
    }

    private fun compareEntry(b: ByteArray, from: Int, target: ByteArray): Int {
        var i = from
        var k = 0
        while (i < b.size && b[i] != 10.toByte() && k < target.size) {
            val x = b[i].toInt() and 0xFF
            val y = target[k].toInt() and 0xFF
            if (x != y) return x - y
            i++
            k++
        }
        val endOfEntry = i >= b.size || b[i] == 10.toByte()
        return when {
            endOfEntry && k == target.size -> 0
            endOfEntry -> -1
            else -> 1
        }
    }

    /**
     * True when [domain] belongs to adult content and the filter is on.
     * [context] is optional: without it the already-loaded list (or just the
     * keyword heuristics, if nothing was loaded yet) is used.
     */
    fun shouldBlock(domain: String, context: Context? = null): Boolean {
        if (!enabled) return false
        if (isAlwaysAllowed(domain)) return false
        val host = domain.trim().lowercase().removeSuffix(".")
        if (host.isEmpty() || host.length > 253) return false
        context?.let { load(it) } ?: run { appContext?.let { load(it) } }
        if (buf != null) {
            var d = host
            while (true) {
                if (listContains(d)) {
                    noteBlocked(host)
                    return true
                }
                val dot = d.indexOf('.')
                if (dot < 0) break
                d = d.substring(dot + 1)
                if (!d.contains('.')) break
            }
        }
        if (blockedKeywords.any { host.contains(it) }) {
            noteBlocked(host)
            return true
        }
        return false
    }

    private fun noteBlocked(host: String) {
        val n = blockedCount.incrementAndGet()
        if (n <= 10 || n % 50 == 0) {
            AppLog.info(LogCategory.VPN, "Adult content blocked: $host (total=$n)")
        }
    }
}
