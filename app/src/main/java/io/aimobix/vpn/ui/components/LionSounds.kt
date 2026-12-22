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

    /** One step of a melody: a ToneGenerator tone held for [ms] milliseconds. */
    private data class Note(val tone: Int, val ms: Int)

    /** A selectable chime. [key] is what gets persisted. */
    data class Sound(val key: String, val labelFa: String, val labelEn: String, val notes: List<Note>)

    // ToneGenerator tone constants used below (all are short, pleasant UI tones).
    private val ACK = ToneGenerator.TONE_PROP_ACK
    private val BEEP = ToneGenerator.TONE_PROP_BEEP
    private val BEEP2 = ToneGenerator.TONE_PROP_BEEP2
    private val PROMPT = ToneGenerator.TONE_PROP_PROMPT
    private val NACK = ToneGenerator.TONE_PROP_NACK

    val ConnectSounds: List<Sound> = listOf(
        Sound(
            "soft", "زنگ ملایم", "Soft bell",
            listOf(Note(ACK, 140), Note(BEEP, 110), Note(ACK, 200)),
        ),
        Sound(
            "rise", "صعودی", "Rising",
            listOf(Note(BEEP, 90), Note(BEEP, 90), Note(BEEP2, 90), Note(ACK, 240)),
        ),
        Sound(
            "double", "دو ضربه", "Double ping",
            listOf(Note(BEEP2, 110), Note(BEEP2, 110)),
        ),
        Sound(
            "chime", "چایم", "Chime",
            listOf(Note(PROMPT, 110), Note(ACK, 130), Note(BEEP2, 160), Note(ACK, 260)),
        ),
        Sound(
            "deep", "پایین و آرام", "Deep calm",
            listOf(Note(PROMPT, 180), Note(PROMPT, 180), Note(ACK, 300)),
        ),
    )

    /** Played when the tunnel drops or an error is shown. */
    private val DisconnectNotes = listOf(Note(ACK, 120), Note(PROMPT, 120), Note(NACK, 220))

    const val PREFS_NAME = "lion_sounds"
    const val KEY_ENABLED = "sounds_enabled"
    const val KEY_CONNECT_SOUND = "connect_sound"
    const val KEY_DISCONNECT_SOUND = "disconnect_sound"

    private val _enabled = mutableStateOf(true)
    val enabled: State<Boolean> get() = _enabled

    private val _connectKey = mutableStateOf(ConnectSounds.first().key)
    val connectKey: State<String> get() = _connectKey

    private val _disconnectEnabled = mutableStateOf(true)
    val disconnectEnabled: State<Boolean> get() = _disconnectEnabled

    @Volatile private var loaded = false
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var playJob: Job? = null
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
        play(sound.notes)
    }

    fun playDisconnect(context: Context) {
        ensureLoaded(context)
        if (!_enabled.value || !_disconnectEnabled.value) return
        play(DisconnectNotes)
    }

    private fun play(notes: List<Note>) {
        playJob?.cancel()
        playJob = scope.launch {
            val gen = tone ?: runCatching { ToneGenerator(AudioManager.STREAM_NOTIFICATION, 85) }
                .getOrNull()?.also { tone = it } ?: return@launch
            synchronized(gen) {
                for (n in notes) {
                    runCatching { gen.startTone(n.tone, n.ms) }
                    delay(n.ms.toLong())
                }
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
