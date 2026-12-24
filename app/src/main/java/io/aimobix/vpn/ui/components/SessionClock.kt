package io.aimobix.vpn.ui.components

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * LionVPN session clock with rewarded time.
 *
 * The free tunnel time is a simple budget the user tops up by watching a
 * rewarded ad: every 30 minutes of connection costs 30 minutes of budget and
 * each watched ad adds back [AD_REWARD_MINUTES]. The budget is persisted, so
 * closing the app does not reset it, and a running countdown is exposed as a
 * [State] the UI can show ("چقدر وقت داری تا قطع شود").
 *
 * Ads themselves are pluggable: [setAdPlayer] installs whatever plays them
 * (an AdMob rewarded ad, a network's interstitial, or the in-app house ad
 * page). Until one is installed the "watch" button is disabled rather than
 * pretending an ad played.
 */
object SessionClock {

    /** Minutes granted when the user starts: 30 free minutes. */
    const val START_MINUTES = 30

    /** Minutes added per watched ad. */
    const val AD_REWARD_MINUTES = 30

    /** Minutes a single connection runs before an ad is required. */
    const val SESSION_BLOCK_MINUTES = 30

    private const val PREFS = "lion_session_clock"
    private const val KEY_BUDGET_MS = "budget_ms"
    private const val KEY_TOTAL_WATCHED = "total_ads_watched"

    /**
     * Direct-Link URL of the ad network (Adsterra zone). When set, the app
     * shows the real ad in a WebView instead of the built-in house ad.
     */
    const val DEFAULT_AD_URL = "https://araplhn.org/4/afb2950ec14b8055bb3f3c43037780e0"

    /** The ad URL actually used; overwritten by [setAdUrl] when needed. */
    @Volatile
    var adUrl: String = DEFAULT_AD_URL

    // Not `setAdUrl`: the `var adUrl` already generates that JVM setter.
    fun updateAdUrl(url: String) {
        adUrl = url.trim()
    }

    /** Plays one rewarded ad; the callback fires only when it was really watched. */
    fun interface AdPlayer {
        fun show(onRewarded: () -> Unit, onFailed: (String) -> Unit)
    }

    private var adPlayer: AdPlayer? = null

    private val _remainingMs = mutableStateOf(0L)
    /** Remaining tunnel time in milliseconds (counts down while connected). */
    val remainingMs: State<Long> get() = _remainingMs

    private val _adsWatched = mutableStateOf(0)
    val adsWatched: State<Int> get() = _adsWatched

    /**
     * Increments every time a reward lands, so the UI can tell the user how
     * much was added ("+۳۰ دقیقه") and what the new total is.
     */
    private val _rewardTick = mutableStateOf(0)
    val rewardTick: State<Int> get() = _rewardTick

    private val _adPlaying = mutableStateOf(false)
    val adPlaying: State<Boolean> get() = _adPlaying

    private val _lastAdError = mutableStateOf("")
    val lastAdError: State<String> get() = _lastAdError

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var tickJob: Job? = null
    private var prefs: SharedPreferences? = null

    /** True while the tunnel is up and the clock is supposed to run. */
    @Volatile
    private var wanted = false

    /**
     * Fired exactly once when the budget reaches zero while counting.
     * The VPN service installs this to disconnect the tunnel itself, so
     * the cutoff works even when no UI screen is open ("بعد از تموم وقت
     * خودکار اپ قطع بشه").
     */
    @Volatile
    var onTimeExpired: (() -> Unit)? = null

    @Volatile
    private var expiryNotified = false

    /** Installs the ad implementation (AdMob rewarded, house ad, …). */
    fun setAdPlayer(player: AdPlayer?) {
        adPlayer = player
    }

    fun hasAdPlayer(): Boolean = adPlayer != null

    fun ensureLoaded(context: Context) {
        if (prefs != null) return
        synchronized(this) {
            if (prefs != null) return
            val p = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            prefs = p
            var budget = p.getLong(KEY_BUDGET_MS, -1L)
            if (budget < 0) budget = START_MINUTES * 60_000L
            _remainingMs.value = budget
            _adsWatched.value = p.getInt(KEY_TOTAL_WATCHED, 0)
        }
    }

    private fun save() {
        prefs?.edit()
            ?.putLong(KEY_BUDGET_MS, _remainingMs.value)
            ?.putInt(KEY_TOTAL_WATCHED, _adsWatched.value)
            ?.apply()
    }

    /** Starts burning the budget once the tunnel is up. Idempotent. */
    fun startCounting(context: Context) {
        ensureLoaded(context)
        wanted = true
        if (tickJob?.isActive == true) return
        tickJob = scope.launch {
            while (true) {
                delay(1000)
                val left = (_remainingMs.value - 1000).coerceAtLeast(0)
                _remainingMs.value = left
                if (left % 30_000 == 0L || left == 0L) save()
                if (left == 0L) {
                    if (!expiryNotified) {
                        expiryNotified = true
                        runCatching { onTimeExpired?.invoke() }
                            .onFailure { android.util.Log.w("SessionClock", "onTimeExpired failed", it) }
                    }
                    break
                }
            }
        }
    }

    /**
     * The clock keeps running like a wall clock: disconnecting does NOT stop
     * it, only the ad playback pauses it briefly. Kept for API compatibility.
     */
    fun stopCounting() {
        save()
    }

    /**
     * Cancels the running countdown but remembers that it should resume
     * (used while an ad plays). [resumeIfWanted] restarts it afterwards.
     */
    private fun pauseForAd() {
        tickJob?.cancel()
        tickJob = null
    }

    private fun resumeIfWanted(context: Context) {
        if (wanted) startCounting(context)
    }

    fun hasTimeLeft(): Boolean = _remainingMs.value > 0

    /**
     * Shows a rewarded ad and adds [AD_REWARD_MINUTES] on success. Returns
     * false when no ad player is installed or the ad failed.
     */
    fun watchAdForTime(context: Context) {
        ensureLoaded(context)
        val player = adPlayer
        if (player == null) {
            _lastAdError.value = "پخش‌کنندهٔ تبلیغات تنظیم نشده است"
            return
        }
        if (_adPlaying.value) return
        _adPlaying.value = true
        _lastAdError.value = ""
        if (tickJob?.isActive == true) pauseForAd()
        player.show(
            onRewarded = {
                expiryNotified = false
                _remainingMs.value += AD_REWARD_MINUTES * 60_000L
                _adsWatched.value += 1
                _rewardTick.value += 1
                _adPlaying.value = false
                save()
                resumeIfWanted(context)
            },
            onFailed = { msg ->
                _lastAdError.value = msg
                _adPlaying.value = false
                resumeIfWanted(context)
            },
        )
    }

    /** Human readable countdown, e.g. "۲۹:۵۹" or "1h 05m". */
    fun format(ms: Long): String {
        val totalSec = (ms / 1000).coerceAtLeast(0)
        val h = totalSec / 3600
        val m = (totalSec % 3600) / 60
        val s = totalSec % 60
        return if (h > 0) "%dh %02dm".format(h, m) else "%02d:%02d".format(m, s)
    }
}

/**
 * Reads the session clock and keeps it ticking in the composition.
 *
 * [connected] is accepted for call-site clarity but the clock runs either way
 * (like a wall clock), so the user always sees the real remaining time.
 */
@Composable
fun rememberSessionClock(connected: Boolean): Long {
    val ctx = LocalContext.current
    LaunchedEffect(Unit) {
        SessionClock.ensureLoaded(ctx)
        SessionClock.startCounting(ctx)
    }
    return SessionClock.remainingMs.value
}
