package io.aimobix.vpn.engine.aether

import android.content.Context

/** Persisted Aether method settings (protocol + carrier). */
object AetherSettingsStore {

    private const val PREFS = "aether_method"
    private const val KEY_PROTOCOL = "protocol"
    private const val KEY_TRANSPORT = "transport"

    data class Settings(
        /** masque | wg | gool */
        val protocol: String = "masque",
        /** h3 | h2 | auto (MASQUE/gool carrier) */
        val transport: String = "h3",
    )

    fun load(context: Context): Settings {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return Settings(
            protocol = prefs.getString(KEY_PROTOCOL, "masque").orEmpty().ifBlank { "masque" },
            transport = prefs.getString(KEY_TRANSPORT, "h3").orEmpty().ifBlank { "h3" },
        )
    }

    fun save(context: Context, settings: Settings) {
        val protocol = settings.protocol.takeIf { it in PROTOCOLS } ?: "masque"
        val transport = settings.transport.takeIf { it in TRANSPORTS } ?: "h3"
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PROTOCOL, protocol)
            .putString(KEY_TRANSPORT, transport)
            .apply()
    }

    val PROTOCOLS = listOf("masque", "wg", "gool")
    val TRANSPORTS = listOf("h3", "h2", "auto")
}
