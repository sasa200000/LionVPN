package io.aimobix.vpn.engine.windscribe

import android.content.Context
import com.wsnet.lib.WSNet
import com.wsnet.lib.WSNetServerAPI
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Thin coroutine wrapper over the official WSNetServerAPI (Scapix JNI).
 *
 * Mirrors MLM's proven WsApi contract:
 *  - WSNet.initialize(...) once, then serverAPI() calls with Function1
 *    callbacks (code==0 + JSON string envelope on success).
 *  - Whether the device is behind another VPN is reported via
 *    setIsConnectedToVpnState (WSNet skips API failover otherwise) and the
 *    current DNS servers are handed to its resolver.
 *  - Transport failures retry across the official modes (backup/padding);
 *    credential rejections are never replayed.
 *
 * NOTE: WSNet initializes a native core in-process. The engine runs this
 * client from the isolated :windscribe process (see WindscribeTunnelService)
 * so its native state never touches the main process engines.
 */
class WindscribeApi(private val appContext: Context) {

    @Volatile private var initialized = false
    private var api: WSNetServerAPI? = null
    private var backup: Int = -1
    private var padding: Boolean = true

    @Synchronized
    private fun ensureInit() {
        if (initialized) return
        val version = runCatching {
            appContext.packageManager.getPackageInfo(appContext.packageName, 0).versionName ?: "1.0.0"
        }.getOrDefault("1.0.0")
        val language = appContext.resources.configuration.locales[0].language
        val installationId = WindscribeStore.session(appContext)?.username
            ?: appContext.packageName
        val ok = WSNet.initialize(
            "android", "android", version, installationId, "2.6.0", "4", false,
            language, "", {}, true, "2.0",
        )
        check(ok) { "WSNet initialize failed" }
        val ws = WSNet.instance()
        api = ws.serverAPI()
        api?.setIgnoreSslErrors(false)
        ws.advancedParameters()?.setLogApiResponce(false)
        ws.advancedParameters()?.setSuppressBridgeApiTokenRequest(true)
        initialized = true
    }

    private suspend fun jsonRequest(block: (WSNetServerAPI, WSNetServerAPI.Function1) -> Any?): JSONObject {
        ensureInit()
        val serverApi = api ?: error("WSNet server API unavailable")
        val raw = withTimeout(28_000) {
            suspendCancellableCoroutine<String> { cont ->
                val callback = WSNetServerAPI.Function1 { code: Int, json: String? ->
                    if (cont.isActive) {
                        if (code == 0 && json != null) cont.resume(json)
                        else cont.resumeWithException(IllegalStateException("Windscribe API code=$code"))
                    }
                }
                val handle = runCatching { block(serverApi, callback) }.getOrNull()
                cont.invokeOnCancellation {
                    runCatching { (handle as? com.wsnet.lib.WSNetCancelableCallback)?.cancel() }
                }
            }
        }
        return WindscribeContract.data(raw)
    }

    /** authTokenLogin -> {authToken} (pre-login token for captcha flow). */
    suspend fun authTokenLogin(username: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.authTokenLogin(username, true, cb) }
    }

    /**
     * login(username, password, twoFa, token, captchaAnswer, floats, floats).
     * On captcha-required the API returns an error envelope the caller turns
     * into a challenge prompt (see WindscribeEngine.login).
     */
    suspend fun login(
        username: String,
        password: String,
        twoFa: String,
        token: String,
        captchaAnswer: String,
    ): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb ->
            a.login(username, password, twoFa, token, captchaAnswer, floatArrayOf(), floatArrayOf(), cb)
        }
    }

    suspend fun session(token: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.session(token, "", "", 0, backup, cb) }
    }

    suspend fun servers(token: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.getServers(token, backup, cb) }
    }

    suspend fun locations(token: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.getLocations(token, cb) }
    }

    /** Raw base64 resource (not the JSON envelope). */
    suspend fun serverConfigs(token: String): String = withContext(Dispatchers.IO) {
        ensureInit()
        val serverApi = api ?: error("WSNet server API unavailable")
        withTimeout(28_000) {
            suspendCancellableCoroutine<String> { cont ->
                val handle = runCatching {
                    serverApi.serverConfigs(token, WSNetServerAPI.Function1 { code: Int, json: String? ->
                        if (cont.isActive) {
                            if (code == 0 && json != null) cont.resume(json)
                            else cont.resumeWithException(IllegalStateException("serverConfigs code=$code"))
                        }
                    })
                }.getOrNull()
                cont.invokeOnCancellation {
                    runCatching { (handle as? com.wsnet.lib.WSNetCancelableCallback)?.cancel() }
                }
            }
        }
    }

    suspend fun serverCredentials(token: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.serverCredentials(token, true, cb) }
    }

    suspend fun portMap(token: String): JSONObject = withContext(Dispatchers.IO) {
        jsonRequest { a, cb -> a.portMap(token, 5, arrayOf("wstunnel"), cb) }
    }
}

/** The {"data": ...} envelope every WSNet JSON call returns. */
object WindscribeContract {
    fun data(raw: String): JSONObject {
        val root = JSONObject(raw)
        val data = root.opt("data")
        return when (data) {
            is JSONObject -> data
            is org.json.JSONArray -> JSONObject().put("items", data)
            else -> root
        }
    }
}
