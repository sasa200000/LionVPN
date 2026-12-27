package io.aimobix.vpn.ui.components

import android.content.Context
import android.content.SharedPreferences
import android.media.AudioManager
import android.media.ToneGenerator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * LionVPN connection sounds: several short chimes, a master on/off switch and
 * a separate sound for disconnect, all synthesized with [ToneGenerator] so the
 * APK carries no audio assets and nothing has to be licensed.
 *
 * Preferences live in their own SharedPreferences file (like [NeonDanceStore]),
 * so the sound settings never touch the main AppSettings model.
 */
object LionSounds {

    /**
     * A selectable chime. [key] is what gets persisted; [notes] are
     * (ToneGenerator tone, milliseconds) steps played in order.
     */
    data class Sound(
        val key: String,
        val labelFa: String,
        val labelEn: String,
        val notes: List<Pair<Int, Int>>,
    )

    // ToneGenerator tone constants used below (all are short, pleasant UI tones).
    private val ACK = ToneGenerator.TONE_PROP_ACK
    private val BEEP = ToneGenerator.TONE_PROP_BEEP
    private val BEEP2 = ToneGenerator.TONE_PROP_BEEP2
    private val PROMPT = ToneGenerator.TONE_PROP_PROMPT
    private val NACK = ToneGenerator.TONE_PROP_NACK

    val ConnectSounds: List<Sound> = listOf(
        Sound(
            "soft", "زنگ ملایم", "Soft bell",
            listOf(ACK to 140, BEEP to 110, ACK to 200),
        ),
        Sound(
            "rise", "صعودی", "Rising",
            listOf(BEEP to 90, BEEP to 90, BEEP2 to 90, ACK to 240),
        ),
        Sound(
            "double", "دو ضربه", "Double ping",
            listOf(BEEP2 to 110, BEEP2 to 110),
        ),
        Sound(
            "chime", "چایم", "Chime",
            listOf(PROMPT to 110, ACK to 130, BEEP2 to 160, ACK to 260),
        ),
        Sound(
            "deep", "پایین و آرام", "Deep calm",
            listOf(PROMPT to 180, PROMPT to 180, ACK to 300),
        ),
        Sound(
            "triple", "سه ضربه", "Triple",
            listOf(BEEP to 80, BEEP2 to 80, ACK to 260),
        ),
        Sound(
            "spark", "جرقه", "Spark",
            listOf(BEEP2 to 70, ACK to 90, BEEP2 to 70, ACK to 200),
        ),
        Sound(
            "orbit", "مدار", "Orbit",
            listOf(PROMPT to 100, BEEP to 100, PROMPT to 100, ACK to 240),
        ),
        // Sentinel: never plays its own (empty) notes — playConnect() picks a
        // different chime from the list above on every connect.
        Sound(KEY_RANDOM, "هر بار صدای جدید", "Random each time", emptyList()),
    )

    /** Played when the tunnel drops or an error is shown. */
    private val DisconnectNotes = listOf(ACK to 120, PROMPT to 120, NACK to 220)

    const val PREFS_NAME = "lion_sounds"
    const val KEY_ENABLED = "sounds_enabled"
    const val KEY_CONNECT_SOUND = "connect_sound"
    const val KEY_DISCONNECT_SOUND = "disconnect_sound"
    /** Sentinel sound key: a different chime on every connect. */
    const val KEY_RANDOM = "random"

    private val _enabled = mutableStateOf(true)
    val enabled: State<Boolean> get() = _enabled

    private val _connectKey = mutableStateOf(ConnectSounds.first().key)
    val connectKey: State<String> get() = _connectKey

    private val _disconnectEnabled = mutableStateOf(true)
    val disconnectEnabled: State<Boolean> get() = _disconnectEnabled

    @Volatile private var loaded = false
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var playJob: Job? = null
    private var lastRandomKey: String? = null
    @Volatile private var tone: ToneGenerator? = null

    fun ensureLoaded(context: Context) {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val p = prefs(context)
            _enabled.value = p.getBoolean(KEY_ENABLED, true)
            _connectKey.value = p.getString(KEY_CONNECT_SOUND, ConnectSounds.first().key) ?: ConnectSounds.first().key
            _disconnectEnabled.value = p.getBoolean(KEY_DISCONNECT_SOUND, true)
            loaded = true
        }
    }

    fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun setEnabled(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, value).apply()
        _enabled.value = value
        if (!value) stop()
    }

    fun setDisconnectEnabled(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_DISCONNECT_SOUND, value).apply()
        _disconnectEnabled.value = value
    }

    fun setConnectSound(context: Context, sound: Sound) {
        prefs(context).edit().putString(KEY_CONNECT_SOUND, sound.key).apply()
        _connectKey.value = sound.key
    }

    /** The user's current connect chime (falls back to the first one). */
    fun current(context: Context): Sound {
        ensureLoaded(context)
        return ConnectSounds.firstOrNull { it.key == _connectKey.value } ?: ConnectSounds.first()
    }

    /** Plays the chime at [index] (defaults to the saved one); used for previews too. */
    fun playConnect(context: Context, index: Int? = null) {
        ensureLoaded(context)
        if (!_enabled.value) return
        val sound = index?.let { ConnectSounds.getOrNull(it) } ?: current(context)
        if (sound.key == KEY_RANDOM) {
            // Random: a different chime on every connect, never twice in a row.
            val options = ConnectSounds.filter { it.key != KEY_RANDOM }
            val pick = options.filter { it.key != lastRandomKey }.randomOrNull() ?: options.random()
            lastRandomKey = pick.key
            play(pick.notes)
        } else {
            play(sound.notes)
        }
    }

    fun playDisconnect(context: Context) {
        ensureLoaded(context)
        if (!_enabled.value || !_disconnectEnabled.value) return
        play(DisconnectNotes)
    }

    private fun play(notes: List<Pair<Int, Int>>) {
        playJob?.cancel()
        playJob = scope.launch {
            val gen = tone ?: runCatching { ToneGenerator(AudioManager.STREAM_NOTIFICATION, 85) }
                .getOrNull()?.also { tone = it } ?: return@launch
            // No lock is held across delay(): a suspended coroutine inside a
            // synchronized block would block the other callers (and Kotlin
            // rejects it at compile time). ToneGenerator calls are already
            // serialised by the single playJob.
            for ((toneId, ms) in notes) {
                runCatching { gen.startTone(toneId, ms) }
                delay(ms.toLong())
            }
        }
    }

    fun stop() {
        playJob?.cancel()
        runCatching { tone?.stopTone() }
    }

    /** Releases the ToneGenerator (call from the app's shutdown path if ever needed). */
    fun release() {
        stop()
        runCatching { tone?.release() }
        tone = null
    }
}

/** Reads the sound settings once per screen and returns them as a triple. */
@Composable
fun rememberSoundSettings(): Triple<Boolean, String, Boolean> {
    val ctx = LocalContext.current
    LaunchedEffect(Unit) { LionSounds.ensureLoaded(ctx) }
    return Triple(
        LionSounds.enabled.value,
        LionSounds.connectKey.value,
        LionSounds.disconnectEnabled.value,
    )
}
