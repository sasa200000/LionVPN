package io.aimobix.vpn.engine.windscribe

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject

/**
 * Windscribe account + selection store.
 *
 * The session token comes from WSNetServerAPI.login (official native API);
 * it is kept in private prefs. The user's password is NEVER stored — login
 * is a one-time exchange for the token the native API manages afterwards
 * (same contract MLM's repository follows). Server configs (WireGuard
 * templates, base64) are cached per server id.
 */
object WindscribeStore {

    private const val PREFS = "windscribe_method"
    private const val KEY_TOKEN = "auth_token"
    private const val KEY_USERNAME = "username"
    private const val KEY_SELECTED_SERVER = "selected_server"
    private const val KEY_PROTOCOL = "protocol" // WG_UDP | WG_TCP | OPENVPN_TCP ...
    private const val KEY_PORT = "port"

    data class Session(val token: String, val username: String)

    data class Selection(
        /** "" = auto (best location from getLocations). */
        val serverId: String = "",
        val protocol: String = "WG_UDP",
        val port: Int = 443,
    )

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun session(context: Context): Session? {
        val p = prefs(context)
        val token = p.getString(KEY_TOKEN, "").orEmpty()
        if (token.isBlank()) return null
        return Session(token, p.getString(KEY_USERNAME, "").orEmpty())
    }

    fun saveSession(context: Context, token: String, username: String) {
        prefs(context).edit()
            .putString(KEY_TOKEN, token)
            .putString(KEY_USERNAME, username)
            .apply()
    }

    fun clearSession(context: Context) {
        prefs(context).edit()
            .remove(KEY_TOKEN)
            .remove(KEY_USERNAME)
            .apply()
    }

    fun selection(context: Context): Selection {
        val p = prefs(context)
        return Selection(
            serverId = p.getString(KEY_SELECTED_SERVER, "").orEmpty(),
            protocol = p.getString(KEY_PROTOCOL, "WG_UDP").orEmpty().ifBlank { "WG_UDP" },
            port = p.getInt(KEY_PORT, 443),
        )
    }

    fun saveSelection(context: Context, selection: Selection) {
        prefs(context).edit()
            .putString(KEY_SELECTED_SERVER, selection.serverId)
            .putString(KEY_PROTOCOL, selection.protocol)
            .putInt(KEY_PORT, selection.port)
            .apply()
    }

    /** Cached base64 serverConfigs template (raw resource, not JSON envelope). */
    fun cachedServerConfigs(context: Context): String =
        prefs(context).getString("server_configs_b64", "").orEmpty()

    fun saveServerConfigs(context: Context, b64: String) {
        prefs(context).edit().putString("server_configs_b64", b64).apply()
    }

    fun cachedCredentials(context: Context): JSONObject? {
        val raw = prefs(context).getString("credentials_json", "").orEmpty()
        if (raw.isBlank()) return null
        return runCatching { JSONObject(raw) }.getOrNull()
    }

    fun saveCredentials(context: Context, json: JSONObject) {
        prefs(context).edit().putString("credentials_json", json.toString()).apply()
    }

    /**
     * Decodes the base64 serverConfigs resource into its JSON text.
     * java.util.Base64 (mime decoder tolerates whitespace/newlines like
     * android DEFAULT) so host unit tests can exercise it without the
     * not-mocked android stub; desugaring keeps it on API 24+.
     */
    fun decodeServerConfigs(b64: String): String =
        String(java.util.Base64.getMimeDecoder().decode(b64), Charsets.UTF_8)
}
