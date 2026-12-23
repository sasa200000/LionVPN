package io.aimobix.vpn.engine.core

import android.content.Context
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.service.AppLog
import java.util.concurrent.atomic.AtomicInteger

/**
 * Optional adult-content filter ("Safe mode") for DNS names.
 *
 * It is a plain blocklist of known adult domains plus the usual keyword
 * heuristics, checked next to AdBlock in the DNS layer, so it applies to
 * every engine that resolves names through [GlobalDnsResolver] without
 * touching any engine code. It is a parental-control convenience, NOT a
 * guarantee: a determined child can use encrypted DNS or a different app,
 * which is why the tunnel's own DNS must stay in use.
 */
object AdultFilter {

    private const val PREFS = "lion_safety"
    private const val KEY_ENABLED = "adult_filter_enabled"

    @Volatile
    private var enabled: Boolean = false

    @Volatile
    private var loaded: Boolean = false

    private val blockedCount = AtomicInteger(0)

    /** Well-known adult domains (suffix match, so every subdomain is covered). */
    private val blockedSuffixes: List<String> = listOf(
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
        "youporn.com", "youjizz.com", "spankbang.com", "brazzers.com", "bangbros.com",
        "realitykings.com", "naughtyamerica.com", "mofos.com", "twistys.com",
        "javhd.com", "javbus.com", "javlibrary.com", "txxx.com", "tube8.com",
        "beeg.com", "drtuber.com", "eporner.com", "hclips.com", "hdzog.com",
        "hentaihaven.xxx", "nhentai.net", "e-hentai.org", "hanime.tv",
        "chaturbate.com", "stripchat.com", "livejasmin.com", "bongacams.com",
        "cam4.com", "myfreecams.com", "onlyfans.com", "fansly.com",
        "porntrex.com", "porn.com", "sex.com", "xxx.com", "18hq.com",
        "literotica.com", "rule34.xxx", "gelbooru.com", "sankakucomplex.com",
    )

    /** Keywords that catch mirror/new domains the list above does not know. */
    private val blockedKeywords: List<String> = listOf(
        "porn", "xxx", "hentai", "sexcam", "camgirl", "xnxx", "xvideo",
        "adultvideo", "milf", "javhd", "nsfw",
    )

    fun ensureLoaded(context: Context) {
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

    /** True when [domain] belongs to adult content and the filter is on. */
    fun shouldBlock(domain: String): Boolean {
        if (!enabled) return false
        val host = domain.trim().lowercase().removeSuffix(".")
        if (host.isEmpty()) return false
        val hit = blockedSuffixes.any { host == it || host.endsWith(".$it") } ||
            blockedKeywords.any { host.contains(it) }
        if (hit) {
            val n = blockedCount.incrementAndGet()
            if (n <= 10 || n % 50 == 0) {
                AppLog.info(LogCategory.VPN, "Adult content blocked: $host (total=$n)")
            }
        }
        return hit
    }
}
