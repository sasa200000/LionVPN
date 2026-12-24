package io.aimobix.vpn.engine.psiphon

import android.content.Context

/** Persisted Psiphon method settings (egress region). */
object PsiphonSettingsStore {

    private const val PREFS = "psiphon_method"
    private const val KEY_REGION = "egress_region"

    data class Settings(
        /** "" = fastest; otherwise a Psiphon region code (e.g. "DE", "NL", "US"). */
        val egressRegion: String = "",
    )

    fun load(context: Context): Settings {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return Settings(egressRegion = prefs.getString(KEY_REGION, "").orEmpty())
    }

    fun save(context: Context, settings: Settings) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_REGION, settings.egressRegion.trim().uppercase())
            .apply()
    }
}
