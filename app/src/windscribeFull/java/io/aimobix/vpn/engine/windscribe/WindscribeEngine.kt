package io.aimobix.vpn.engine.windscribe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import androidx.core.content.ContextCompat
import io.aimobix.vpn.BuildConfig
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor
import io.aimobix.vpn.service.AppLog
import io.aimobix.vpn.service.ConnectTrace
import io.aimobix.vpn.service.VpnStateBus
import io.aimobix.vpn.service.WindscribeTunnelService
import java.util.Base64
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

/**
 * Windscribe method (free account): official WSNetServerAPI for auth +
 * server list, WireGuard tunnel in the isolated `:windscribe` process.
 *
 * Login flow (MLM-proven contract): authTokenLogin -> login(...) with an
 * optional captcha answer. The panel (Method Settings) collects
 * username/password/2FA/captcha and calls [login]; the session token is
 * stored by [WindscribeStore], the password never persists.
 *
 * Connect flow: serverCredentials + serverConfigs templates -> .conf text
 * -> WindscribeTunnelService (GoBackend + real-traffic proof).
 */
class WindscribeEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "وینداسکرایب",
        nameEn = "Windscribe",
        engineTag = "WG",
        supportsConfigs = true,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.WINDSCRIBE_CORE_BUNDLED,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        supportsCustomAdBlockList = false, // ROBERT is Windscribe's own filter (not wired yet)
        supportsEncryptedDns = false,
        supportsIpv6Dns = false,
        supportsSplitTunnel = true, // GoBackend honors excluded apps via its own tunnel options? (service-level)
        supportsAutoMtu = false,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = false,
    )

    override val isCoreBundled: Boolean = BuildConfig.WINDSCRIBE_CORE_BUNDLED

    @Volatile private var appContext: Context? = null
    @Volatile private var currentPolicy: GlobalVpnPolicy = GlobalVpnPolicy()
    @Volatile private var tunnelUp: Boolean = false
    @Volatile private var activeLocation: String = ""
    @Volatile private var receiverRegistered: Boolean = false
    @Volatile private var pendingConnect: CompletableDeferred<Result<String>>? = null
    @Volatile private var pendingStop: CompletableDeferred<Unit>? = null

    /** Last captcha challenge text returned by the API (for the panel). */
    @Volatile var lastCaptchaChallenge: String = ""

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != WindscribeTunnelService.BROADCAST_STATE) return
            val state = intent.getStringExtra(WindscribeTunnelService.EXTRA_STATE).orEmpty()
            val location = intent.getStringExtra(WindscribeTunnelService.EXTRA_LOCATION2).orEmpty()
            val detail = intent.getStringExtra(WindscribeTunnelService.EXTRA_DETAIL).orEmpty()
            val error = intent.getStringExtra(WindscribeTunnelService.EXTRA_ERROR).orEmpty()
            when (state) {
                WindscribeTunnelService.STATE_CONNECTING -> {
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                }
                WindscribeTunnelService.STATE_CONNECTED -> {
                    tunnelUp = true
                    if (location.isNotBlank()) {
                        activeLocation = location
                        VpnStateBus.updateLocation(location)
                    }
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                    pendingConnect?.complete(Result.success(location))
                    AppLog.info(LogCategory.NET, "Windscribe tunnel UP ($detail)")
                }
                WindscribeTunnelService.STATE_ERROR -> {
                    val msg = error.ifBlank { "Windscribe tunnel error" }
                    AppLog.error(LogCategory.NET, "Windscribe tunnel error: $msg")
                    tunnelUp = false
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException(msg)))
                    } else {
                        VpnStateBus.setError(msg)
                    }
                }
                WindscribeTunnelService.STATE_DISCONNECTED -> {
                    val wasUp = tunnelUp
                    tunnelUp = false
                    pendingStop?.complete(Unit)
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException("Windscribe tunnel stopped")))
                    } else if (wasUp) {
                        VpnStateBus.setDisconnected()
                    }
                }
            }
        }
    }

    private fun ensureReceiver(context: Context) {
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val ctx = context.applicationContext
            val filter = IntentFilter(WindscribeTunnelService.BROADCAST_STATE)
            ContextCompat.registerReceiver(
                ctx, stateReceiver, filter, ContextCompat.RECEIVER_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    override suspend fun warmUp(context: Context) {
        appContext = context.applicationContext
        ensureReceiver(context)
    }

    // ------------------------------------------------------------ account

    sealed class LoginOutcome {
        data class Success(val username: String) : LoginOutcome()
        /** The API asked for a captcha answer; [challenge] is its prompt. */
        data class CaptchaRequired(val challenge: String) : LoginOutcome()
        data class Failed(val message: String) : LoginOutcome()
    }

    /**
     * Full login: authTokenLogin (pre-token) then login(...). The password
     * lives only for this call. On captcha-required the caller re-invokes
     * with [captchaAnswer] (the pre-token is re-fetched each time, matching
     * the official flow).
     */
    suspend fun login(
        context: Context,
        username: String,
        password: String,
        twoFa: String = "",
        captchaAnswer: String = "",
    ): LoginOutcome = withContext(Dispatchers.IO) {
        check(isCoreBundled) { "Windscribe core (wsnet.aar) is not bundled in this build" }
        try {
            val api = WindscribeApi(context.applicationContext)
            val pre = api.authTokenLogin(username)
            val token = pre.optString("authToken").ifBlank { pre.optString("token") }
            // With an empty answer this first login attempt discovers whether
            // the account requires a captcha; the challenge text itself is
            // returned inside the pre-token envelope (captcha.ascii_art,
            // MooshVpn-proven), so surface it immediately instead of burning
            // a doomed login round-trip first.
            if (captchaAnswer.isBlank()) {
                val challenge = captchaChallengeOf(pre)
                if (challenge.isNotBlank()) {
                    lastCaptchaChallenge = challenge
                    return@withContext LoginOutcome.CaptchaRequired(challenge)
                }
            }
            val account = api.login(username, password, twoFa, token, captchaAnswer)
            val authToken = account.optString("authToken").ifBlank { account.optString("sessionAuthToken") }
            val sessionToken = account.optString("sessionToken")
                .ifBlank { authToken }
                .ifBlank { account.optString("authTokenValue") }
            if (sessionToken.isBlank()) {
                val challenge = account.optString("captchaChallenge")
                    .ifBlank { account.optString("challenge") }
                if (challenge.isNotBlank() || account.optBoolean("captchaRequired")) {
                    lastCaptchaChallenge = challenge
                    return@withContext LoginOutcome.CaptchaRequired(challenge)
                }
                return@withContext LoginOutcome.Failed(
                    account.optString("errorMessage").ifBlank { "Windscribe login failed" },
                )
            }
            WindscribeStore.saveSession(context, sessionToken, username)
            LoginOutcome.Success(username)
        } catch (t: Throwable) {
            AppLog.warn(LogCategory.NET, "Windscribe login failed: ${t.message}")
            LoginOutcome.Failed(t.message ?: t.javaClass.simpleName)
        }
    }

    fun logout(context: Context) {
        WindscribeStore.clearSession(context)
    }

    /**
     * Extracts the ASCII captcha challenge from an authTokenLogin envelope.
     * The API returns `captcha.ascii_art` base64-encoded (the shape MooshVpn's
     * WindscribeApi.decodeCaptchaArt handles); a raw challenge string is also
     * accepted from `captchaChallenge`/`challenge` fields. Returns "" when no
     * captcha is required — the caller then proceeds straight to login.
     */
    internal fun captchaChallengeOf(pre: JSONObject): String {
        val captcha = pre.optJSONObject("captcha")
        val art = captcha?.optString("ascii_art")?.takeIf { it.isNotBlank() }
        if (art != null) return decodeCaptchaArt(art)
        return pre.optString("captchaChallenge").ifBlank { pre.optString("challenge") }
    }

    /** Base64-decodes the API's ASCII captcha art (falls back to raw text). */
    internal fun decodeCaptchaArt(raw: String): String {
        val trimmed = raw.trim()
        return runCatching {
            String(Base64.getMimeDecoder().decode(trimmed), Charsets.UTF_8)
        }.getOrDefault(trimmed)
    }

    fun isSignedIn(context: Context): Boolean =
        WindscribeStore.session(context) != null

    // ------------------------------------------------------------ tunnel

    override suspend fun start(
        vpnService: VpnService,
        createBuilder: () -> VpnService.Builder,
        policy: GlobalVpnPolicy,
    ) {
        withContext(Dispatchers.IO) {
        val ctx = vpnService.applicationContext
        appContext = ctx
        currentPolicy = policy
        ensureReceiver(ctx)
        check(isCoreBundled) { "Windscribe core (wsnet.aar) is not bundled in this build" }
        val session = WindscribeStore.session(ctx)
            ?: throw IllegalStateException("Windscribe: sign in first (Method Settings)")
        val api = WindscribeApi(ctx)
        // Refresh the session envelope (also validates the token).
        val sessionJson = api.session(session.token)
        val credentials = api.serverCredentials(session.token).also {
            WindscribeStore.saveCredentials(ctx, it)
        }
        val templatesB64 = api.serverConfigs(session.token).also {
            WindscribeStore.saveServerConfigs(ctx, it)
        }
        val selection = WindscribeStore.selection(ctx)
        val wgConf = buildWgConf(templatesB64, credentials, selection)
            ?: throw IllegalStateException("Windscribe: no WireGuard config for the selected server")
        val location = locationLabel(selection, sessionJson)

        AppLog.info(LogCategory.NET, "Windscribe connect: server=${selection.serverId.ifBlank { "auto" }} proto=${selection.protocol}")
        ConnectTrace.record("Windscribe connect")

        val deferred = CompletableDeferred<Result<String>>()
        pendingConnect = deferred
        VpnStateBus.updateDetail("Windscribe · $location …")
        WindscribeTunnelService.start(ctx, wgConf, location)
        val result = withTimeoutOrNull(120_000L) { deferred.await() }
            ?: throw IllegalStateException("Windscribe connect timed out")
        result.getOrThrow()
        }
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext
        val stopped = CompletableDeferred<Unit>()
        pendingStop = stopped
        WindscribeTunnelService.stop(ctx)
        withTimeoutOrNull(8_000L) { stopped.await() }
        tunnelUp = false
        pendingStop = null
    }

    override suspend fun refreshConfig() = Unit

    override suspend fun applyPolicy(policy: GlobalVpnPolicy, restartIfNeeded: Boolean) {
        currentPolicy = policy
    }

    // ------------------------------------------------------------ server list

    override suspend fun refreshServerConfigs(
        fetchRemote: Boolean,
        protocolFilter: String,
    ): List<ServerConfigItem> = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext emptyList()
        val session = WindscribeStore.session(ctx) ?: return@withContext emptyList()
        val selection = WindscribeStore.selection(ctx)
        val items = runCatching {
            val api = WindscribeApi(ctx)
            val locations = api.locations(session.token)
            parseLocations(locations, selection)
        }.getOrDefault(emptyList())
        if (items.isNotEmpty()) {
            VpnStateBus.updateServerConfigs(items, selection.serverId.ifBlank { "auto" }, methodId = ID)
        }
        items
    }

    override suspend fun testServerConfigs(protocolFilter: String) = Unit

    override suspend fun testSingleServerConfig(tag: String) = Unit

    override suspend fun selectServerConfig(tag: String, protocolFilter: String?) {
        val ctx = appContext ?: return
        val current = WindscribeStore.selection(ctx)
        WindscribeStore.saveSelection(ctx, current.copy(serverId = tag))
    }

    override fun selectedServerTag(): String {
        val ctx = appContext ?: return "auto"
        return WindscribeStore.selection(ctx).serverId.ifBlank { "auto" }
    }

    override fun isRunning(): Boolean = tunnelUp

    override fun currentLocation(): String = activeLocation

    // ------------------------------------------------------------ wg conf

    /**
     * Builds a WireGuard .conf from the base64 serverConfigs template +
     * credentials. The template is keyed by server id; each entry carries
     * wgConf-style fields. Auto (blank server) picks the first location
     * node in the template.
     */
    fun buildWgConf(templatesB64: String, credentials: JSONObject, selection: WindscribeStore.Selection): String? {
        val text = WindscribeStore.decodeServerConfigs(templatesB64)
        val root = runCatching { JSONObject(text) }.getOrNull() ?: return null
        val servers = root.optJSONObject("servers") ?: root
        val serverNode = when {
            selection.serverId.isNotBlank() -> servers.optJSONObject(selection.serverId)
            else -> firstServerNode(servers)
        } ?: return null
        val confTemplate = serverNode.optString("wgConf")
            .ifBlank { serverNode.optString("wireguardConfig") }
            .ifBlank { serverNode.optString("config") }
        if (confTemplate.isBlank()) return null
        val privateKey = credentials.optString("privateKey")
            .ifBlank { credentials.optString("wgPrivateKey") }
        val addresses = credentials.optString("ipAddress")
            .ifBlank { serverNode.optString("ipAddress") }
        return renderWgConf(confTemplate, privateKey, addresses)
    }

    private fun firstServerNode(servers: JSONObject): JSONObject? {
        val keys = servers.keys()
        while (keys.hasNext()) {
            val node = servers.optJSONObject(keys.next())
            if (node != null) return node
        }
        return null
    }

    private fun renderWgConf(template: String, privateKey: String, addresses: String): String {
        val out = StringBuilder()
        var inInterface = false
        for (raw in template.lineSequence()) {
            val line = raw.trim()
            val lower = line.lowercase()
            when {
                lower == "[interface]" -> {
                    inInterface = true
                    out.appendLine(line)
                }
                lower == "[peer]" -> {
                    inInterface = false
                    out.appendLine(line)
                }
                inInterface && lower.startsWith("privatekey") && privateKey.isNotBlank() -> {
                    out.appendLine("PrivateKey = $privateKey")
                }
                inInterface && (lower.startsWith("address") || lower.startsWith("dns")) && addresses.isNotBlank() && lower.startsWith("address") -> {
                    out.appendLine("Address = $addresses")
                }
                else -> out.appendLine(raw)
            }
        }
        return out.toString().trim()
    }

    private fun parseLocations(locations: JSONObject, selection: WindscribeStore.Selection): List<ServerConfigItem> {
        val nodes = locations.optJSONArray("nodes") ?: locations.optJSONArray("locations") ?: return emptyList()
        val out = ArrayList<ServerConfigItem>(nodes.length())
        for (i in 0 until nodes.length()) {
            val node = nodes.optJSONObject(i) ?: continue
            val id = node.optString("id").ifBlank { node.optString("serverId") }
            if (id.isBlank()) continue
            val country = node.optString("countryName").ifBlank { node.optString("country") }
            val city = node.optString("cityName").ifBlank { node.optString("city") }
            val code = node.optString("countryCode").ifBlank { node.optString("country_code") }
            out.add(
                ServerConfigItem(
                    tag = id,
                    type = selection.protocol,
                    country = country,
                    countryCode = code,
                    city = city,
                    serverHost = node.optString("hostname").ifBlank { node.optString("host") },
                    isSelected = id == selection.serverId,
                    isLantern = false,
                    protocolBadge = selection.protocol,
                    protocolKind = selection.protocol,
                    serverName = listOf(country, city).filter { it.isNotBlank() }.joinToString(" · ").ifBlank { id },
                ),
            )
        }
        return out
    }

    private fun locationLabel(selection: WindscribeStore.Selection, sessionJson: JSONObject): String {
        val city = sessionJson.optString("cityName").ifBlank { sessionJson.optString("city") }
        val country = sessionJson.optString("countryName").ifBlank { sessionJson.optString("country") }
        val joined = listOf(country, city).filter { it.isNotBlank() }.joinToString(" · ")
        return joined.ifBlank { selection.serverId.ifBlank { "Windscribe" } }
    }

    companion object {
        const val ID = "windscribe"
        @Volatile var instance: WindscribeEngine? = null
    }
}
